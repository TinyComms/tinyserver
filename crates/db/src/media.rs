//! Attachment type policy: extension, MIME, and magic must agree.
//! Raster uploads are re-encoded so polyglot trailers never hit disk.

use std::io::Cursor;
use std::num::NonZeroU64;

use image::codecs::gif::{GifDecoder, GifEncoder, Repeat};
use image::codecs::jpeg::JpegDecoder;
use image::codecs::png::PngDecoder;
use image::codecs::webp::WebPDecoder;
use image::{AnimationDecoder, ImageDecoder, ImageFormat};
use tokio::sync::{Semaphore, SemaphorePermit};

use crate::messages::MessageError;

const MAX_EDGE: u64 = 16_384;
const MAX_PIXELS: u64 = 40_000_000;
/// A server icon or an avatar is shown small. A source this size decodes to 16 MiB of RGBA, or
/// 32 MiB of 16-bit RGBA.
const ICON_MAX_PIXELS: u64 = 4_000_000;
const MAX_GIF_FRAMES: u64 = 500;
/// The most a decode may hold, at the bytes a pixel of its color type really takes. The count
/// comes from the decoder: 16-bit RGBA is 8 bytes a pixel, not the 4 of `Rgba8`.
const MAX_RGBA: u64 = 256 * 1024 * 1024;
const MAX_ASPECT: u64 = 50;
const MAX_ZIP_ENTRIES: usize = 1024;
const MAX_ZIP_UNCOMPRESSED: u64 = 200 * 1024 * 1024;

/// How many images the whole process decodes at once. One decode may hold `MAX_RGBA` of decoded
/// pixels and, while a 16-bit PNG is re-encoded, as much again, so uploads that arrive together
/// take turns instead of adding up to more memory than the container has.
const DECODES_AT_ONCE: usize = 2;
static DECODES: Semaphore = Semaphore::const_new(DECODES_AT_ONCE);

/// Waits for a turn to decode. Nothing is refused for being busy.
async fn decode_turn() -> Result<SemaphorePermit<'static>, MessageError> {
    DECODES
        .acquire()
        .await
        .map_err(|_| MessageError::Unavailable)
}

/// Runs `work` on the blocking pool, off the async workers. The turn goes with the work, so a
/// request that goes away mid-decode keeps its turn until the decode really ends.
async fn decode_with<T, F>(turn: SemaphorePermit<'static>, work: F) -> Result<T, MessageError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let _turn = turn;
        work()
    })
    .await
    .map_err(|_| MessageError::Unavailable)
}

/// `rewrite_raster`, in its turn and off the async workers. Every request path decodes through
/// this.
pub(crate) async fn rewrite_raster_in_turn(
    bytes: &[u8],
    mime: &str,
) -> Result<Rewritten, MessageError> {
    let turn = decode_turn().await?;
    // Copied once the turn has come, so an upload that is waiting holds no second copy.
    let bytes = bytes.to_vec();
    let mime = mime.to_string();
    decode_with(turn, move || rewrite_raster(&bytes, &mime)).await?
}

/// Whether zip/7z/rar/tar/gz/bz2 may persist as kind `file`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Archives {
    Denied,
    Allowed,
}

/// A name, MIME, and kind that passed type policy.
pub struct Classified {
    pub name: String,
    pub mime: String,
    pub kind: &'static str,
}

/// Bytes and dimensions after a lossless-enough re-encode of png/jpeg/webp/gif.
pub struct Rewritten {
    pub bytes: Vec<u8>,
    pub mime: String,
    pub kind: &'static str,
    pub width: i32,
    pub height: i32,
}

/// Classify an upload. Size caps stay in `prepare`; this is type policy only.
///
/// MIME is trimmed, stripped of parameters, and lowercased here, so a caller that
/// skips `normalize_mime` still cannot sneak `TEXT/HTML` past the refuse list.
pub fn classify(
    name: &str,
    mime: &str,
    bytes: &[u8],
    archives: Archives,
) -> Result<Classified, MessageError> {
    if bytes.is_empty() {
        return Err(MessageError::Invalid);
    }
    let mime = mime
        .split(';')
        .next()
        .unwrap_or(mime)
        .trim()
        .to_ascii_lowercase();
    if mime.is_empty() {
        return Err(MessageError::Invalid);
    }
    let ext = file_extension(name);
    if ext.as_deref().is_some_and(refused_extension) {
        return Err(MessageError::UnsupportedMedia);
    }
    if refused_mime(&mime) {
        return Err(MessageError::UnsupportedMedia);
    }
    if sniff_pe(bytes) || sniff_elf(bytes) {
        return Err(MessageError::UnsupportedMedia);
    }
    if archive_forbidden(ext.as_deref(), &mime, bytes, archives) {
        return Err(MessageError::UnsupportedMedia);
    }
    if ext
        .as_deref()
        .is_some_and(|ext| !extension_fits(ext, &mime))
    {
        return Err(MessageError::UnsupportedMedia);
    }
    let kind = kind_from_mime(ext.as_deref(), &mime, bytes)?;
    if let Some(detected) = infer::get(bytes) {
        if !mimes_compatible(detected.mime_type(), &mime) {
            return Err(MessageError::UnsupportedMedia);
        }
    }
    Ok(Classified {
        name: name.to_string(),
        mime,
        kind,
    })
}

/// Server icon and user avatar. Sniff, classify, and re-encode so a polyglot trailer is not
/// what gets stored. The 256 KiB cap applies to the rewritten bytes. A rewrite failure fails
/// the upload. GIF and every non-image stay unsupported. So does a source over
/// `ICON_MAX_PIXELS`, which is refused from its header, before a decode and before a turn.
pub async fn prepare_icon(bytes: &[u8]) -> Result<Rewritten, MessageError> {
    let mime = crate::server::sniff_image(bytes).ok_or(MessageError::UnsupportedMedia)?;
    let name = match mime {
        "image/png" => "icon.png",
        "image/jpeg" => "icon.jpg",
        "image/webp" => "icon.webp",
        _ => return Err(MessageError::UnsupportedMedia),
    };
    let classified = classify(name, mime, bytes, Archives::Denied)?;
    reject_icon_caps(bytes, &classified.mime)?;
    let rewritten = rewrite_raster_in_turn(bytes, &classified.mime).await?;
    if rewritten.bytes.is_empty() {
        return Err(MessageError::UnsupportedMedia);
    }
    if rewritten.bytes.len() > crate::server::ICON_MAX {
        return Err(MessageError::TooLarge);
    }
    Ok(rewritten)
}

/// Custom community emoji or sticker. Supports PNG, JPEG, WebP, and GIF (animated).
/// Re-encodes via `rewrite_raster_in_turn`. Emoji are capped at 256 KiB after rewrite;
/// stickers are capped at 512 KiB and 512×512 px.
pub async fn prepare_emoji(bytes: &[u8], kind: &str) -> Result<(Rewritten, bool), MessageError> {
    let mime = match crate::server::sniff_image(bytes) {
        Some(m) => m,
        None if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") => "image/gif",
        None => return Err(MessageError::UnsupportedMedia),
    };
    let name = match mime {
        "image/png" => "emoji.png",
        "image/jpeg" => "emoji.jpg",
        "image/webp" => "emoji.webp",
        "image/gif" => "emoji.gif",
        _ => return Err(MessageError::UnsupportedMedia),
    };
    let classified = classify(name, mime, bytes, Archives::Denied)?;
    if classified.mime != "image/gif" {
        reject_icon_caps(bytes, &classified.mime)?;
    }
    let rewritten = rewrite_raster_in_turn(bytes, &classified.mime).await?;
    if rewritten.bytes.is_empty() {
        return Err(MessageError::UnsupportedMedia);
    }
    let (max_bytes, max_edge) = if kind == "sticker" {
        (
            crate::emoji::STICKER_MAX_BYTES,
            Some(crate::emoji::STICKER_MAX_PX),
        )
    } else {
        (crate::emoji::EMOJI_MAX_BYTES, None)
    };
    if let Some(edge) = max_edge {
        if rewritten.width > edge || rewritten.height > edge {
            return Err(MessageError::TooLarge);
        }
    }
    if rewritten.bytes.len() > max_bytes {
        return Err(MessageError::TooLarge);
    }
    let animated = rewritten.mime == "image/gif";
    Ok((rewritten, animated))
}

/// Re-encode a classified raster. Header caps run before a full decode.
/// Post-rewrite byte size is checked by `save_attachment` against `image_max_bytes`.
pub fn rewrite_raster(bytes: &[u8], mime: &str) -> Result<Rewritten, MessageError> {
    let format = format_of(mime)?;
    let kind = kind_of_raster(mime)?;
    if format == ImageFormat::Gif {
        let (width, height) = gif_check_caps(bytes)?;
        rewrite_gif(bytes, width, height, kind)
    } else {
        let (width, height, bytes_per_pixel) = header_shape(bytes, format)?;
        reject_caps(width, height, 1, bytes_per_pixel)?;
        rewrite_still(bytes, format, mime, kind)
    }
}

/// Header only. The same refusal `reject_caps` gives an image with too many pixels.
fn reject_icon_caps(bytes: &[u8], mime: &str) -> Result<(), MessageError> {
    let (width, height, _) = header_shape(bytes, format_of(mime)?)?;
    if u64::from(width).saturating_mul(u64::from(height)) > ICON_MAX_PIXELS {
        return Err(MessageError::UnsupportedMedia);
    }
    Ok(())
}

fn format_of(mime: &str) -> Result<ImageFormat, MessageError> {
    match mime {
        "image/png" => Ok(ImageFormat::Png),
        "image/jpeg" => Ok(ImageFormat::Jpeg),
        "image/webp" => Ok(ImageFormat::WebP),
        "image/gif" => Ok(ImageFormat::Gif),
        _ => Err(MessageError::UnsupportedMedia),
    }
}

fn kind_of_raster(mime: &str) -> Result<&'static str, MessageError> {
    match mime {
        "image/gif" => Ok("gif"),
        "image/png" | "image/jpeg" | "image/webp" => Ok("image"),
        _ => Err(MessageError::UnsupportedMedia),
    }
}

/// Header only: width, height, and the bytes `image` holds for one decoded pixel of this image.
/// That is the decoder's own color type, so a 16-bit RGBA PNG counts 8 bytes and not the 4 of
/// `Rgba8`.
fn header_shape(bytes: &[u8], format: ImageFormat) -> Result<(u32, u32, u64), MessageError> {
    let cursor = Cursor::new(bytes);
    match format {
        ImageFormat::Png => decoded_shape(PngDecoder::new(cursor)),
        ImageFormat::Jpeg => decoded_shape(JpegDecoder::new(cursor)),
        ImageFormat::WebP => decoded_shape(WebPDecoder::new(cursor)),
        _ => Err(MessageError::UnsupportedMedia),
    }
}

/// A decoder that has read its header: its dimensions and the bytes a decoded pixel takes.
fn decoded_shape<D: ImageDecoder>(
    decoder: image::ImageResult<D>,
) -> Result<(u32, u32, u64), MessageError> {
    let decoder = decoder.map_err(|_| MessageError::UnsupportedMedia)?;
    let (width, height) = decoder.dimensions();
    let bytes_per_pixel = u64::from(decoder.color_type().bytes_per_pixel());
    Ok((width, height, bytes_per_pixel))
}

/// `bytes_per_pixel` is what the decode really holds for a pixel, so `MAX_RGBA` is the decoded
/// buffer's size and not four times the pixel count.
fn reject_caps(
    width: u32,
    height: u32,
    frames: u32,
    bytes_per_pixel: u64,
) -> Result<(), MessageError> {
    let width = u64::from(width);
    let height = u64::from(height);
    let frames = u64::from(frames);
    if width == 0 || height == 0 || frames == 0 {
        return Err(MessageError::UnsupportedMedia);
    }
    if width > MAX_EDGE || height > MAX_EDGE {
        return Err(MessageError::UnsupportedMedia);
    }
    if frames > MAX_GIF_FRAMES {
        return Err(MessageError::UnsupportedMedia);
    }
    let pixels = width.saturating_mul(height).saturating_mul(frames);
    if pixels > MAX_PIXELS {
        return Err(MessageError::UnsupportedMedia);
    }
    if pixels.saturating_mul(bytes_per_pixel) > MAX_RGBA {
        return Err(MessageError::UnsupportedMedia);
    }
    let long = width.max(height);
    let short = width.min(height);
    if long > short.saturating_mul(MAX_ASPECT) {
        return Err(MessageError::UnsupportedMedia);
    }
    Ok(())
}

/// Header/metadata only: `skip_frame_decoding` so a 1×1 screen with huge frames
/// cannot spend the bomb budget on `collect_frames`.
fn gif_check_caps(bytes: &[u8]) -> Result<(u32, u32), MessageError> {
    let mut options = gif::DecodeOptions::new();
    options.skip_frame_decoding(true);
    options.set_memory_limit(match NonZeroU64::new(MAX_RGBA) {
        Some(limit) => gif::MemoryLimit::Bytes(limit),
        None => gif::MemoryLimit::Unlimited,
    });
    let mut decoder = options
        .read_info(Cursor::new(bytes))
        .map_err(|_| MessageError::UnsupportedMedia)?;
    let screen_w = u32::from(decoder.width());
    let screen_h = u32::from(decoder.height());
    // A decoded GIF frame is `Rgba8`.
    let frame_bytes_per_pixel = u64::from(image::ColorType::Rgba8.bytes_per_pixel());
    let mut max_w = screen_w;
    let mut max_h = screen_h;
    let mut frames = 0u32;
    loop {
        match decoder.next_frame_info() {
            Ok(Some(frame)) => {
                max_w = max_w.max(u32::from(frame.width));
                max_h = max_h.max(u32::from(frame.height));
                frames = frames.saturating_add(1);
                reject_caps(max_w, max_h, frames, frame_bytes_per_pixel)?;
            }
            Ok(None) => break,
            Err(_) => return Err(MessageError::UnsupportedMedia),
        }
    }
    if frames == 0 {
        return Err(MessageError::UnsupportedMedia);
    }
    Ok((screen_w, screen_h))
}

fn rewrite_still(
    bytes: &[u8],
    format: ImageFormat,
    mime: &str,
    kind: &'static str,
) -> Result<Rewritten, MessageError> {
    let img = image::load_from_memory_with_format(bytes, format)
        .map_err(|_| MessageError::UnsupportedMedia)?;
    reject_caps(
        img.width(),
        img.height(),
        1,
        u64::from(img.color().bytes_per_pixel()),
    )?;
    let width = i32::try_from(img.width()).map_err(|_| MessageError::UnsupportedMedia)?;
    let height = i32::try_from(img.height()).map_err(|_| MessageError::UnsupportedMedia)?;
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, format)
        .map_err(|_| MessageError::UnsupportedMedia)?;
    Ok(Rewritten {
        bytes: out.into_inner(),
        mime: mime.to_string(),
        kind,
        width,
        height,
    })
}

fn rewrite_gif(
    bytes: &[u8],
    width: u32,
    height: u32,
    kind: &'static str,
) -> Result<Rewritten, MessageError> {
    let decoder =
        GifDecoder::new(Cursor::new(bytes)).map_err(|_| MessageError::UnsupportedMedia)?;
    let frames = decoder
        .into_frames()
        .collect_frames()
        .map_err(|_| MessageError::UnsupportedMedia)?;
    let frame_count = u64::try_from(frames.len()).unwrap_or(u64::MAX);
    if frames.is_empty() || frame_count > MAX_GIF_FRAMES {
        return Err(MessageError::UnsupportedMedia);
    }
    let width = i32::try_from(width).map_err(|_| MessageError::UnsupportedMedia)?;
    let height = i32::try_from(height).map_err(|_| MessageError::UnsupportedMedia)?;
    let mut out = Vec::new();
    {
        let mut encoder = GifEncoder::new(&mut out);
        encoder
            .set_repeat(Repeat::Infinite)
            .map_err(|_| MessageError::UnsupportedMedia)?;
        encoder
            .encode_frames(frames)
            .map_err(|_| MessageError::UnsupportedMedia)?;
    }
    Ok(Rewritten {
        bytes: out,
        mime: "image/gif".to_string(),
        kind,
        width,
        height,
    })
}

fn file_extension(name: &str) -> Option<String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let base = base.trim_end_matches('.');
    let ext = base.rsplit_once('.')?.1;
    if ext.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

fn refused_extension(ext: &str) -> bool {
    matches!(
        ext,
        "lnk"
            | "iso"
            | "img"
            | "vhd"
            | "vhdx"
            | "html"
            | "htm"
            | "hta"
            | "svg"
            | "js"
            | "vbs"
            | "cmd"
            | "bat"
            | "ps1"
            | "msi"
            | "scr"
            | "jar"
            | "exe"
            | "dll"
            | "com"
            | "pif"
            | "wsf"
            | "one"
            | "docm"
            | "xlsm"
            | "pptm"
            | "dotm"
            | "xltm"
            | "ppsm"
    )
}

fn refused_mime(mime: &str) -> bool {
    mime == "image/svg+xml" || mime == "text/html"
}

fn archive_forbidden(ext: Option<&str>, mime: &str, bytes: &[u8], archives: Archives) -> bool {
    // OOXML is a zip container and stays a document. It is not on the archive opt-in path.
    // A macro package renamed to the plain extension is still a macro: the central directory
    // names `vbaProject.bin`. The entry is not extracted.
    if is_plain_office(ext, mime) {
        return ooxml_has_vba_project(ext, bytes);
    }
    let marked = ext.is_some_and(archive_extension)
        || archive_mime(mime)
        || sniff_archive(bytes)
        || infer_container(bytes);
    if !marked {
        return false;
    }
    if archives == Archives::Denied {
        return true;
    }
    if zip_container(ext, mime, bytes) {
        if ext == Some("zip") && zip_mime(mime) {
            return zip_exceeds_caps(bytes);
        }
        return true;
    }
    // 7z/rar/tar/gz/tgz/bz2 have no table of contents. MIME and extension must name the same
    // kind; `classify` still requires `infer` to agree when it recognizes the bytes.
    !ext.is_some_and(|ext| archive_mime_fits(ext, mime))
}

fn zip_container(ext: Option<&str>, mime: &str, bytes: &[u8]) -> bool {
    ext == Some("zip") || zip_mime(mime) || sniff_zip(bytes)
}

fn zip_mime(mime: &str) -> bool {
    matches!(mime, "application/zip" | "application/x-zip-compressed")
}

fn archive_mime_fits(ext: &str, mime: &str) -> bool {
    match ext {
        "zip" => zip_mime(mime),
        "7z" => mime == "application/x-7z-compressed",
        "rar" => matches!(mime, "application/vnd.rar" | "application/x-rar-compressed"),
        "tar" => matches!(mime, "application/x-tar" | "application/x-gtar"),
        "gz" | "tgz" => matches!(mime, "application/gzip" | "application/x-gzip"),
        "bz2" => matches!(mime, "application/x-bzip2" | "application/x-bzip"),
        _ => false,
    }
}

/// Central directory only. The outer zip is depth 1. An entry named as another archive is depth 2
/// and is not opened. A central directory that fails to parse is refused.
fn zip_exceeds_caps(bytes: &[u8]) -> bool {
    let Ok(archive) = zip::ZipArchive::new(Cursor::new(bytes)) else {
        return true;
    };
    // `len` and `by_index_data` walk a map keyed by filename. A repeated name replaces the
    // earlier record, so that record's size, encryption flag, and symlink bit never reach the loop.
    if archive.has_duplicate_names() {
        return true;
    }
    if archive.len() > MAX_ZIP_ENTRIES {
        return true;
    }
    let mut total = 0u64;
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index_data(index) else {
            return true;
        };
        if entry.encrypted() || entry.is_symlink() {
            return true;
        }
        let Ok(name) = entry.name() else {
            return true;
        };
        if unsafe_zip_name(&name) {
            return true;
        }
        let compressed = entry.compressed_size();
        let plain = entry.size();
        if (compressed == 0 && plain > 0) || plain > compressed.saturating_mul(4) {
            return true;
        }
        total = total.saturating_add(plain);
        if total > MAX_ZIP_UNCOMPRESSED {
            return true;
        }
    }
    false
}

fn unsafe_zip_name(name: &str) -> bool {
    if name.contains("..") || name.contains('\0') {
        return true;
    }
    let bytes = name.as_bytes();
    if bytes
        .first()
        .is_some_and(|byte| *byte == b'/' || *byte == b'\\')
    {
        return true;
    }
    bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()
}

/// `infer` files PDF under `MatcherType::Archive`; that is a document, not a zip.
fn infer_container(bytes: &[u8]) -> bool {
    infer::get(bytes).is_some_and(|detected| {
        detected.matcher_type() == infer::MatcherType::Archive
            && detected.mime_type() != "application/pdf"
    })
}

fn archive_extension(ext: &str) -> bool {
    matches!(ext, "zip" | "7z" | "rar" | "tar" | "gz" | "tgz" | "bz2")
}

fn archive_mime(mime: &str) -> bool {
    matches!(
        mime,
        "application/zip"
            | "application/x-zip-compressed"
            | "application/x-7z-compressed"
            | "application/vnd.rar"
            | "application/x-rar-compressed"
            | "application/x-tar"
            | "application/gzip"
            | "application/x-gzip"
            | "application/x-gtar"
            | "application/x-bzip2"
            | "application/x-bzip"
    )
}

/// `docx` / `xlsx` / `pptx` only. The central-directory filename is enough; the deflated
/// stream is not read. `.doc` / `.xls` / `.ppt` are OLE and are not inspected here.
fn ooxml_has_vba_project(ext: Option<&str>, bytes: &[u8]) -> bool {
    if !matches!(ext, Some("docx" | "xlsx" | "pptx")) {
        return false;
    }
    let Ok(archive) = zip::ZipArchive::new(Cursor::new(bytes)) else {
        return false;
    };
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index_data(index) else {
            continue;
        };
        let Ok(name) = entry.name() else {
            continue;
        };
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name.as_ref());
        if base == "vbaProject.bin" {
            return true;
        }
    }
    false
}

fn is_plain_office(ext: Option<&str>, mime: &str) -> bool {
    match ext {
        Some("doc") => mime == "application/msword",
        Some("docx") => {
            mime == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        }
        Some("xls") => mime == "application/vnd.ms-excel",
        Some("xlsx") => mime == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        Some("ppt") => mime == "application/vnd.ms-powerpoint",
        Some("pptx") => {
            mime == "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        }
        _ => false,
    }
}

fn extension_fits(ext: &str, mime: &str) -> bool {
    match ext {
        "png" => mime == "image/png",
        "jpg" | "jpeg" => mime == "image/jpeg",
        "webp" => mime == "image/webp",
        "gif" => mime == "image/gif",
        "mp4" => mime == "video/mp4",
        "webm" => mime == "video/webm" || mime == "audio/webm",
        "pdf" => mime == "application/pdf",
        "mp3" | "mpeg" | "mpga" => mime == "audio/mpeg",
        "ogg" | "oga" => mime == "audio/ogg",
        "wav" => mime == "audio/wav" || mime == "audio/x-wav",
        "doc" => mime == "application/msword",
        "docx" => mime == "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => mime == "application/vnd.ms-excel",
        "xlsx" => mime == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => mime == "application/vnd.ms-powerpoint",
        "pptx" => {
            mime == "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        }
        _ => true,
    }
}

fn kind_from_mime(
    ext: Option<&str>,
    mime: &str,
    bytes: &[u8],
) -> Result<&'static str, MessageError> {
    let kind = match mime {
        "image/png" if sniff_png(bytes) => "image",
        "image/jpeg" if sniff_jpeg(bytes) => "image",
        "image/webp" if sniff_webp(bytes) => "image",
        "image/gif" if sniff_gif(bytes) => "gif",
        "video/mp4" if sniff_mp4(bytes) => "video",
        "video/webm" if sniff_webm(bytes) => "video",
        "application/pdf" if sniff_pdf(bytes) => "file",
        "application/pdf" => return Err(MessageError::UnsupportedMedia),
        "audio/mpeg" | "audio/ogg" | "audio/wav" | "audio/x-wav" | "audio/webm"
            if audio_agrees(mime, bytes) =>
        {
            "file"
        }
        other
            if other.starts_with("image/")
                || other.starts_with("video/")
                || other.starts_with("audio/") =>
        {
            return Err(MessageError::UnsupportedMedia);
        }
        other if is_office_mime(other) => {
            if is_plain_office(ext, mime) && office_magic(ext, bytes) {
                "file"
            } else {
                return Err(MessageError::UnsupportedMedia);
            }
        }
        _ => "file",
    };
    Ok(kind)
}

fn is_office_mime(mime: &str) -> bool {
    matches!(
        mime,
        "application/msword"
            | "application/vnd.ms-excel"
            | "application/vnd.ms-powerpoint"
            | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            | "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            | "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    )
}

fn office_magic(ext: Option<&str>, bytes: &[u8]) -> bool {
    match ext {
        Some("doc" | "xls" | "ppt") => sniff_ole(bytes),
        Some("docx" | "xlsx" | "pptx") => sniff_zip(bytes),
        _ => false,
    }
}

fn audio_agrees(mime: &str, bytes: &[u8]) -> bool {
    if mime == "audio/webm" && sniff_webm(bytes) {
        return true;
    }
    infer::get(bytes).is_some_and(|detected| mimes_compatible(detected.mime_type(), mime))
}

fn mimes_compatible(inferred: &str, declared: &str) -> bool {
    inferred == declared
        || (inferred == "image/jpeg" && declared == "image/jpg")
        || (inferred == "audio/x-wav" && declared == "audio/wav")
        || (inferred == "audio/wav" && declared == "audio/x-wav")
}

fn sniff_png(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n")
}

fn sniff_jpeg(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF
}

fn sniff_webp(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP"
}

fn sniff_gif(bytes: &[u8]) -> bool {
    bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")
}

fn sniff_mp4(bytes: &[u8]) -> bool {
    let window = &bytes[..bytes.len().min(32)];
    window.windows(4).any(|chunk| chunk == b"ftyp")
}

fn sniff_webm(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3])
}

fn sniff_pdf(bytes: &[u8]) -> bool {
    bytes.starts_with(b"%PDF")
}

fn sniff_pe(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MZ")
}

fn sniff_elf(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF")
}

fn sniff_ole(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")
}

fn sniff_zip(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes[0] == b'P'
        && bytes[1] == b'K'
        && matches!(bytes[2], 3 | 5 | 7)
        && matches!(bytes[3], 4 | 6 | 8)
}

fn sniff_archive(bytes: &[u8]) -> bool {
    sniff_zip(bytes)
        || bytes.starts_with(&[0x1F, 0x8B])
        || bytes.starts_with(b"7z\xBC\xAF'\x1C")
        || bytes.starts_with(b"Rar!\x1A\x07")
        || bytes.starts_with(b"BZh")
        || (bytes.len() >= 262 && &bytes[257..262] == b"ustar")
}

#[cfg(test)]
mod tests {
    use super::{classify as classify_with, rewrite_raster, Archives, Classified};
    use crate::messages::MessageError;

    /// 1×1 RGB PNG (red). Hand-built so the polyglot test does not depend on `image`.
    const TINY_PNG: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8,
        0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0xC9, 0xFE, 0x92, 0xEF, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];

    fn png_crc(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                if crc & 1 == 0 {
                    crc >>= 1;
                } else {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                }
            }
        }
        !crc
    }

    fn png_ihdr(width: u32, height: u32) -> Vec<u8> {
        let mut ihdr = Vec::from(*b"IHDR");
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        let crc = png_crc(&ihdr);
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(&ihdr);
        out.extend_from_slice(&crc.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(b"IEND");
        out.extend_from_slice(&png_crc(b"IEND").to_be_bytes());
        out
    }

    #[test]
    fn rewrite_png_drops_polyglot_trailer() {
        let mut bytes = TINY_PNG.to_vec();
        bytes.extend_from_slice(b"%PDF-1.4");
        let got = rewrite_raster(&bytes, "image/png").expect("rewrite");
        assert!(
            !got.bytes.windows(4).any(|chunk| chunk == b"%PDF"),
            "rewritten PNG still contains a %PDF trailer"
        );
        assert_eq!(got.mime, "image/png");
        assert_eq!(got.kind, "image");
        assert_eq!(got.width, 1);
        assert_eq!(got.height, 1);
    }

    #[test]
    fn rewrite_rejects_pixel_bomb_from_header() {
        let bytes = png_ihdr(100_000, 100_000);
        assert!(
            matches!(
                rewrite_raster(&bytes, "image/png"),
                Err(MessageError::UnsupportedMedia | MessageError::TooLarge)
            ),
            "pixel bomb from IHDR must fail before a full decode"
        );
    }

    /// 1×1 logical screen, four 3200×3200 frames. Screen budget is 1×1×4; spec budget is
    /// 3200×3200×4 = 40.96e6 > 40e6. Each frame is under the gif crate's 50 MiB RGBA limit,
    /// so a screen-only cap would decode instead of refusing from the image descriptor.
    fn gif_1x1_screen_with_large_frames() -> Vec<u8> {
        let mut out = Vec::new();
        let palette = [0, 0, 0, 0xFF, 0xFF, 0xFF];
        {
            let mut encoder = gif::Encoder::new(&mut out, 1, 1, &palette).expect("1×1 GIF screen");
            let pixels = vec![0_u8; 3200 * 3200];
            for _ in 0..4 {
                let frame = gif::Frame::from_indexed_pixels(3200, 3200, pixels.clone(), None);
                encoder.write_frame(&frame).expect("oversized frame");
            }
        }
        out
    }

    #[test]
    fn rewrite_rejects_gif_frame_larger_than_logical_screen() {
        let bytes = gif_1x1_screen_with_large_frames();
        let started = std::time::Instant::now();
        let result = rewrite_raster(&bytes, "image/gif");
        assert!(
            started.elapsed().as_millis() < 200,
            "must refuse from GIF image-descriptor metadata, took {:?}",
            started.elapsed()
        );
        assert!(
            matches!(
                result,
                Err(MessageError::UnsupportedMedia | MessageError::TooLarge)
            ),
            "GIF frame pixels must count toward the bomb budget, not only the 1×1 screen"
        );
    }

    fn classify(name: &str, mime: &str, bytes: &[u8]) -> Result<Classified, MessageError> {
        classify_with(name, mime, bytes, Archives::Denied)
    }

    #[test]
    fn refuses_pe_named_as_png() {
        let mut bytes = b"MZ".to_vec();
        bytes.extend_from_slice(&[0; 64]);
        assert!(matches!(
            classify("photo.png", "image/png", &bytes),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    #[test]
    fn refuses_html_and_svg_and_lnk() {
        assert!(matches!(
            classify("page.html", "text/html", b"<html>hi</html>"),
            Err(MessageError::UnsupportedMedia)
        ));
        assert!(matches!(
            classify("page.HTML", "text/plain", b"hello"),
            Err(MessageError::UnsupportedMedia)
        ));
        assert!(matches!(
            classify(
                "icon.svg",
                "image/svg+xml",
                b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"
            ),
            Err(MessageError::UnsupportedMedia)
        ));
        assert!(matches!(
            classify(
                "shortcut.lnk",
                "application/octet-stream",
                &[0x4C, 0x00, 0x00, 0x00]
            ),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    #[test]
    fn allows_pdf_when_sniff_agrees() {
        let bytes = b"%PDF-1.4\n";
        let got = classify("doc.pdf", "application/pdf", bytes).expect("pdf");
        assert_eq!(got.kind, "file");
        assert_eq!(got.mime, "application/pdf");
    }

    #[test]
    fn refuses_zip_by_default() {
        assert!(matches!(
            classify("mods.zip", "application/zip", b"PK\x03\x04"),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    #[test]
    fn refuses_trailing_dot_weaponized_extensions() {
        assert!(matches!(
            classify_with("payload.js.", "text/plain", b"alert(1)", Archives::Denied),
            Err(MessageError::UnsupportedMedia)
        ));
        assert!(matches!(
            classify_with(
                "page.html.",
                "text/plain",
                b"<html>hi</html>",
                Archives::Denied
            ),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    #[test]
    fn refuses_elf_regardless_of_name() {
        assert!(matches!(
            classify("note.txt", "text/plain", b"\x7fELF"),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    #[test]
    fn refuses_html_mime_even_when_uppercase() {
        assert!(matches!(
            classify("notes.txt", "TEXT/HTML", b"<html>hi</html>"),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    #[test]
    fn uploads_match_their_declared_type() {
        assert_eq!(
            classify("wave.gif", "image/gif", b"GIF89a")
                .expect("gif")
                .kind,
            "gif"
        );
        assert_eq!(
            classify("photo.png", "image/png", b"\x89PNG\r\n\x1a\n")
                .expect("png")
                .kind,
            "image"
        );
        assert_eq!(
            classify("photo.jpg", "image/jpeg", b"\xFF\xD8\xFF")
                .expect("jpeg")
                .kind,
            "image"
        );
        let mut webp = vec![0_u8; 12];
        webp[0..4].copy_from_slice(b"RIFF");
        webp[8..12].copy_from_slice(b"WEBP");
        assert_eq!(
            classify("photo.webp", "image/webp", &webp)
                .expect("webp")
                .kind,
            "image"
        );
        let mut mp4 = vec![0_u8; 16];
        mp4[4..8].copy_from_slice(b"ftyp");
        assert_eq!(
            classify("clip.mp4", "video/mp4", &mp4).expect("mp4").kind,
            "video"
        );
        assert_eq!(
            classify("clip.webm", "video/webm", &[0x1A, 0x45, 0xDF, 0xA3])
                .expect("webm")
                .kind,
            "video"
        );
        assert!(matches!(
            classify("doc.pdf", "application/pdf", b"not-a-pdf"),
            Err(MessageError::UnsupportedMedia)
        ));
        assert!(matches!(
            classify("photo.png", "image/png", b"GIF89a"),
            Err(MessageError::UnsupportedMedia)
        ));
        assert!(matches!(
            classify("photo.bmp", "image/bmp", b"BM"),
            Err(MessageError::UnsupportedMedia)
        ));
        assert!(matches!(
            classify("wave.gif", "image/gif", b""),
            Err(MessageError::Invalid)
        ));
    }

    fn allow(name: &str, mime: &str, bytes: &[u8]) -> Result<Classified, MessageError> {
        classify_with(name, mime, bytes, Archives::Allowed)
    }

    fn stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;

        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, data) in files {
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            writer.start_file(*name, options).expect("zip entry");
            writer.write_all(data).expect("zip bytes");
        }
        writer.finish().expect("zip finish").into_inner()
    }

    /// Central-directory sizes, as the bomb cap reads them. Proves the fixture
    /// before `classify` is asked to refuse it.
    fn central_entry(bytes: &[u8], index: usize) -> (u64, u64, bool, bool) {
        let archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).expect("read zip");
        let entry = archive.by_index_data(index).expect("entry");
        (
            entry.compressed_size(),
            entry.size(),
            entry.encrypted(),
            entry.is_symlink(),
        )
    }

    fn patch_central(
        bytes: &mut [u8],
        name: &str,
        compressed: u32,
        uncompressed: u32,
        encrypt: bool,
    ) {
        let signature = [0x50, 0x4b, 0x01, 0x02];
        let wanted = name.as_bytes();
        let mut index = 0;
        while index + 46 <= bytes.len() {
            if bytes[index..index + 4] == signature {
                let name_len = u16::from_le_bytes([bytes[index + 28], bytes[index + 29]]) as usize;
                let extra_len = u16::from_le_bytes([bytes[index + 30], bytes[index + 31]]) as usize;
                let comment_len =
                    u16::from_le_bytes([bytes[index + 32], bytes[index + 33]]) as usize;
                let name_at = index + 46;
                if name_at + name_len <= bytes.len()
                    && &bytes[name_at..name_at + name_len] == wanted
                {
                    bytes[index + 20..index + 24].copy_from_slice(&compressed.to_le_bytes());
                    bytes[index + 24..index + 28].copy_from_slice(&uncompressed.to_le_bytes());
                    if encrypt {
                        bytes[index + 8] |= 1;
                    }
                    return;
                }
                index += (46 + name_len + extra_len + comment_len).max(1);
                continue;
            }
            index += 1;
        }
        panic!("central directory entry {name} not found");
    }

    /// Rewrite one central-directory filename in place. Lengths must match so the rest of the
    /// directory stays aligned. `ZipWriter` will not emit two records with the same name.
    fn rename_central_entry(bytes: &mut [u8], from: &str, to: &str) {
        assert_eq!(
            from.len(),
            to.len(),
            "rename stays inside the filename field"
        );
        let signature = [0x50, 0x4b, 0x01, 0x02];
        let from_bytes = from.as_bytes();
        let mut index = 0;
        while index + 46 <= bytes.len() {
            if bytes[index..index + 4] == signature {
                let name_len = u16::from_le_bytes([bytes[index + 28], bytes[index + 29]]) as usize;
                let extra_len = u16::from_le_bytes([bytes[index + 30], bytes[index + 31]]) as usize;
                let comment_len =
                    u16::from_le_bytes([bytes[index + 32], bytes[index + 33]]) as usize;
                let name_at = index + 46;
                if name_at + name_len <= bytes.len()
                    && &bytes[name_at..name_at + name_len] == from_bytes
                {
                    bytes[name_at..name_at + name_len].copy_from_slice(to.as_bytes());
                    return;
                }
                index += (46 + name_len + extra_len + comment_len).max(1);
                continue;
            }
            index += 1;
        }
        panic!("central directory entry {from} not found");
    }

    #[test]
    fn allowed_zip_rejects_a_repeated_central_directory_name() {
        use std::io::Write;

        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer
            .add_symlink(
                "same.txt",
                "target.txt",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )
            .expect("symlink entry");
        writer
            .start_file(
                "xxxx.txt",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )
            .expect("benign entry");
        writer.write_all(b"ok").expect("benign bytes");
        let mut bytes = writer.finish().expect("zip finish").into_inner();
        rename_central_entry(&mut bytes, "xxxx.txt", "same.txt");

        let archive = zip::ZipArchive::new(std::io::Cursor::new(bytes.as_slice())).expect("read");
        assert!(
            archive.has_duplicate_names(),
            "fixture must repeat a central-directory name"
        );
        assert_eq!(
            archive.len(),
            1,
            "the later record replaces the earlier one"
        );
        let survivor = archive.by_index_data(0).expect("survivor");
        assert!(
            !survivor.is_symlink(),
            "the kept record is the benign file, so the symlink cap never sees the first record"
        );

        assert!(matches!(
            allow("mods.zip", "application/zip", &bytes),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    #[test]
    fn an_allowed_zip_of_one_text_file_is_a_file() {
        let bytes = stored_zip(&[("hello.txt", b"hello")]);
        let got = allow("notes.zip", "application/zip", &bytes).expect("small zip");
        assert_eq!(got.kind, "file");
        assert_eq!(got.mime, "application/zip");
    }

    #[test]
    fn allowed_zip_rejects_more_than_1024_entries() {
        let ok = many_zip(1024);
        allow("ok.zip", "application/zip", &ok).expect("1024 entries is the limit");

        let over = many_zip(1025);
        assert!(matches!(
            allow("over.zip", "application/zip", &over),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    fn many_zip(count: usize) -> Vec<u8> {
        use std::io::Write;

        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for i in 0..count {
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            writer
                .start_file(format!("f{i}.txt"), options)
                .expect("zip entry");
            writer.write_all(b"x").expect("zip bytes");
        }
        writer.finish().expect("zip finish").into_inner()
    }

    #[test]
    fn allowed_zip_rejects_a_ratio_above_four_to_one() {
        let mut exact = stored_zip(&[("a.txt", b"hello")]);
        patch_central(&mut exact, "a.txt", 10, 40, false);
        assert_eq!(central_entry(&exact, 0).0, 10, "fixture compressed size");
        assert_eq!(central_entry(&exact, 0).1, 40, "fixture uncompressed size");
        allow("a.zip", "application/zip", &exact).expect("4× compressed is the limit");

        let mut over = stored_zip(&[("a.txt", b"hello")]);
        patch_central(&mut over, "a.txt", 10, 41, false);
        assert_eq!(
            (central_entry(&over, 0).0, central_entry(&over, 0).1),
            (10, 41)
        );
        assert!(matches!(
            allow("a.zip", "application/zip", &over),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    #[test]
    fn allowed_zip_rejects_zero_compressed_with_uncompressed_bytes() {
        let mut bytes = stored_zip(&[("a.txt", b"hello")]);
        patch_central(&mut bytes, "a.txt", 0, 5, false);
        let (compressed, plain, encrypted, _) = central_entry(&bytes, 0);
        assert_eq!((compressed, plain, encrypted), (0, 5, false));
        assert!(matches!(
            allow("a.zip", "application/zip", &bytes),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    #[test]
    fn allowed_zip_rejects_total_uncompressed_over_200_mib() {
        const MIB: u32 = 1024 * 1024;
        let mut at_cap = stored_zip(&[("a.txt", b"hello")]);
        let plain_ok = 200 * MIB;
        patch_central(&mut at_cap, "a.txt", plain_ok / 4, plain_ok, false);
        assert_eq!(central_entry(&at_cap, 0).1, u64::from(plain_ok));
        allow("cap.zip", "application/zip", &at_cap).expect("200 MiB is the limit");

        let mut over = stored_zip(&[("a.txt", b"hello")]);
        let plain = 200 * MIB + 1;
        let compressed = plain / 4 + 1;
        patch_central(&mut over, "a.txt", compressed, plain, false);
        assert_eq!(central_entry(&over, 0).1, u64::from(plain));
        assert!(
            central_entry(&over, 0).1 <= central_entry(&over, 0).0.saturating_mul(4),
            "fixture must trip the total cap without also tripping the ratio cap"
        );
        assert!(matches!(
            allow("over.zip", "application/zip", &over),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    #[test]
    fn allowed_zip_rejects_dotdot_absolute_symlink_and_encryption() {
        for name in [
            "../secret.txt",
            "foo/../../etc/passwd",
            "/etc/passwd",
            r"C:\Windows\note.txt",
        ] {
            let bytes = stored_zip(&[(name, b"x")]);
            assert!(
                matches!(
                    allow("mods.zip", "application/zip", &bytes),
                    Err(MessageError::UnsupportedMedia)
                ),
                "{name}"
            );
        }

        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer
            .add_symlink(
                "link",
                "target.txt",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )
            .expect("symlink entry");
        let symlink = writer.finish().expect("zip finish").into_inner();
        assert!(
            central_entry(&symlink, 0).3,
            "fixture must be a unix symlink"
        );
        assert!(matches!(
            allow("mods.zip", "application/zip", &symlink),
            Err(MessageError::UnsupportedMedia)
        ));

        let mut encrypted = stored_zip(&[("a.txt", b"hello")]);
        patch_central(&mut encrypted, "a.txt", 5, 5, true);
        assert!(
            central_entry(&encrypted, 0).2,
            "fixture must set the encryption flag"
        );
        assert!(matches!(
            allow("secret.zip", "application/zip", &encrypted),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    #[test]
    fn allowed_zip_accepts_nested_archive_names_without_inflating() {
        let bytes = stored_zip(&[
            ("readme.txt", b"hi"),
            ("nested.zip", b"PK\x03\x04not-opened"),
            ("nested.7z", b"nope"),
            ("nested.rar", b"nope"),
            ("nested.tar", b"nope"),
            ("nested.gz", b"nope"),
            ("nested.tgz", b"nope"),
            ("nested.bz2", b"nope"),
        ]);
        let got = allow("mods.zip", "application/zip", &bytes).expect("depth 2 by name");
        assert_eq!(got.kind, "file");
    }

    #[test]
    fn allowed_non_zip_needs_mime_and_extension_agreement() {
        assert!(matches!(
            allow("mods.7z", "text/plain", b"not-an-archive"),
            Err(MessageError::UnsupportedMedia)
        ));
        assert_eq!(
            allow("mods.7z", "application/x-7z-compressed", b"not-an-archive")
                .expect("7z mime agrees with extension")
                .kind,
            "file"
        );

        let gz = [0x1f, 0x8b, 0x08];
        assert!(matches!(
            classify("logs.gz", "application/gzip", &gz),
            Err(MessageError::UnsupportedMedia)
        ));
        assert_eq!(
            allow("logs.gz", "application/gzip", &gz)
                .expect("gzip when archives are allowed")
                .kind,
            "file"
        );
        assert!(matches!(
            allow("logs.gz", "text/plain", &gz),
            Err(MessageError::UnsupportedMedia)
        ));
    }

    #[test]
    fn a_renamed_macro_package_is_refused_and_a_plain_docx_is_not() {
        let docx = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        let xlsx = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
        let pptx = "application/vnd.openxmlformats-officedocument.presentationml.presentation";
        let plain = stored_zip(&[("word/document.xml", b"<w:document/>")]);
        let got = classify("notes.docx", docx, &plain).expect("plain docx");
        assert_eq!(got.kind, "file");
        assert_eq!(got.mime, docx);

        for (name, mime, entry) in [
            ("notes.docx", docx, "vbaProject.bin"),
            ("notes.docx", docx, "word/vbaProject.bin"),
            ("sheet.xlsx", xlsx, "xl/vbaProject.bin"),
            ("deck.pptx", pptx, "ppt/vbaProject.bin"),
        ] {
            let bytes = stored_zip(&[
                ("word/document.xml", b"<w:document/>"),
                (entry, b"macro-bytes-without-the-yara-literal"),
            ]);
            assert!(
                matches!(
                    classify(name, mime, &bytes),
                    Err(MessageError::UnsupportedMedia)
                ),
                "{name} with {entry} must be refused"
            );
            assert!(
                matches!(
                    allow(name, mime, &bytes),
                    Err(MessageError::UnsupportedMedia)
                ),
                "{name} stays refused when archives are allowed"
            );
        }

        let archive = stored_zip(&[("vbaProject.bin", b"not an office package")]);
        assert_eq!(
            allow("mods.zip", "application/zip", &archive)
                .expect("a zip may contain that name when archives are allowed")
                .kind,
            "file"
        );
    }

    #[tokio::test]
    async fn an_icon_drops_a_polyglot_trailer() {
        let mut bytes = TINY_PNG.to_vec();
        bytes.extend_from_slice(b"%PDF-1.4");
        let got = super::prepare_icon(&bytes).await.expect("rewritten icon");
        assert!(
            !got.bytes.windows(4).any(|chunk| chunk == b"%PDF"),
            "stored icon still contains a %PDF trailer"
        );
        assert_eq!(got.mime, "image/png");
        assert!(got.bytes.len() <= crate::server::ICON_MAX);
        assert!(matches!(
            super::prepare_icon(b"GIF89a").await,
            Err(MessageError::UnsupportedMedia)
        ));
        assert!(matches!(
            super::prepare_icon(b"not an image").await,
            Err(MessageError::UnsupportedMedia)
        ));
    }

    /// A solid image is a few kilobytes as a PNG however many pixels it has.
    fn solid_png(width: u32, height: u32) -> Vec<u8> {
        let mut out = std::io::Cursor::new(Vec::new());
        image::RgbImage::new(width, height)
            .write_to(&mut out, image::ImageFormat::Png)
            .expect("png");
        out.into_inner()
    }

    /// A solid 16-bit RGBA PNG, encoded as fast as `image` can: the over-budget one is 288 MB of
    /// pixels before deflate. Decoded, `image` holds 8 bytes for each of its pixels.
    fn solid_png16(width: u32, height: u32) -> Vec<u8> {
        let image = image::ImageBuffer::<image::Rgba<u16>, Vec<u16>>::new(width, height);
        let mut out = Vec::new();
        image
            .write_with_encoder(image::codecs::png::PngEncoder::new_with_quality(
                &mut out,
                image::codecs::png::CompressionType::Fast,
                image::codecs::png::FilterType::NoFilter,
            ))
            .expect("16-bit png");
        out
    }

    #[tokio::test]
    async fn an_icon_over_four_megapixels_is_refused_from_its_header() {
        // Cut off where the pixels begin: the signature, IHDR, and the start of the first IDAT.
        // There is nothing here to decode, so the answer either way came from the header.
        let bytes = solid_png(2001, 2000);
        let small = solid_png(2000, 2000);
        assert!(matches!(
            super::reject_icon_caps(&bytes[..48], "image/png"),
            Err(MessageError::UnsupportedMedia)
        ));
        assert!(super::reject_icon_caps(&small[..48], "image/png").is_ok());
        assert!(rewrite_raster(&small[..48], "image/png").is_err());

        // A real image of that size is a fine message image and no icon. Every turn is taken
        // while the icon is refused, so the refusal waited for none and decoded nothing.
        assert!(bytes.len() < crate::server::ICON_MAX, "{}", bytes.len());
        let as_message = rewrite_raster(&bytes, "image/png").expect("a message image");
        assert_eq!(as_message.width, 2001);
        let turns = super::DECODES
            .acquire_many(super::DECODES_AT_ONCE as u32)
            .await
            .expect("turns");
        assert!(matches!(
            super::prepare_icon(&bytes).await,
            Err(MessageError::UnsupportedMedia)
        ));
        drop(turns);
        let got = super::prepare_icon(&small).await.expect("four megapixels");
        assert_eq!((got.width, got.height), (2000, 2000));
    }

    /// 6000×6000 is 36 M pixels, inside the 40 M pixel cap. As 16-bit RGBA that decodes to
    /// 36 M × 8 = 288,000,000 bytes, outside the 256 MiB byte cap. The caps counted 4 bytes a
    /// pixel, 144,000,000, and let the image through to a full decode and a re-encode.
    #[test]
    fn a_16_bit_png_over_the_byte_budget_is_refused_from_its_header() {
        // Prove the fixture before the refusal is asked for.
        let bytes = solid_png16(6000, 6000);
        assert_eq!(
            (bytes[24], bytes[25]),
            (16, 6),
            "fixture must say bit depth 16 and colour type 6 (RGBA) in its IHDR"
        );
        assert!(
            bytes.len() < 8 * 1024 * 1024,
            "fixture is {} bytes on the wire; the default image cap is 8 MiB",
            bytes.len()
        );
        let small = solid_png16(2000, 2000);
        let decoded = image::load_from_memory(&small).expect("the fixture decodes");
        assert!(
            matches!(&decoded, image::DynamicImage::ImageRgba16(_)),
            "image must decode 16-bit RGBA to Rgba16, not Rgba8"
        );
        let pixels: u64 = 6000 * 6000;
        let bytes_per_pixel = u64::from(decoded.color().bytes_per_pixel());
        assert!(
            pixels <= super::MAX_PIXELS && pixels * bytes_per_pixel > super::MAX_RGBA,
            "fixture must be inside the pixel cap and outside the byte cap"
        );
        // A 16-bit image inside the byte cap is a message image like any other.
        let got = rewrite_raster(&small, "image/png").expect("a 16-bit message image");
        assert_eq!((got.width, got.height), (2000, 2000));

        // The big one is refused from its header, with the error `POST /v1/media` answers 415,
        // and in no time: no pixel was decoded.
        let started = std::time::Instant::now();
        let result = rewrite_raster(&bytes, "image/png");
        let took = started.elapsed();
        match result {
            Err(MessageError::UnsupportedMedia) => {}
            Ok(rewritten) => panic!(
                "a 6000×6000 16-bit RGBA PNG, {} bytes decoded, was rewritten to {}×{}",
                pixels * bytes_per_pixel,
                rewritten.width,
                rewritten.height
            ),
            Err(other) => panic!("refused as {other:?}, not unsupported_media"),
        }
        assert!(
            took.as_millis() < 200,
            "must refuse from IHDR, before a decode, took {took:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_more_than_two_images_are_decoded_at_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        static MOST: AtomicUsize = AtomicUsize::new(0);

        let mut waiting = Vec::new();
        for _ in 0..8 {
            waiting.push(tokio::spawn(async {
                let turn = super::decode_turn().await.expect("turn");
                super::decode_with(turn, || {
                    let running = RUNNING.fetch_add(1, Ordering::SeqCst) + 1;
                    MOST.fetch_max(running, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    RUNNING.fetch_sub(1, Ordering::SeqCst);
                })
                .await
                .expect("decode");
            }));
        }
        // All eight finish: the ones past the second waited and were not refused.
        for task in waiting {
            task.await.expect("task");
        }
        // Never more than two. It is exactly two unless another test in this process is
        // decoding too, since the turns are the whole process's.
        let most = MOST.load(Ordering::SeqCst);
        assert!((1..=super::DECODES_AT_ONCE).contains(&most), "{most}");
    }

    #[test]
    fn a_docx_is_not_bomb_capped() {
        let bytes = stored_zip(&[
            ("word/document.xml", b"<w:document/>"),
            ("../secret.txt", b"nope"),
        ]);
        let mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        let got = allow("doc.docx", mime, &bytes).expect("docx stays a document");
        assert_eq!(got.kind, "file");
        assert_eq!(got.mime, mime);
    }

    #[tokio::test]
    async fn prepare_emoji_accepts_png_and_gif_and_rejects_oversized_stickers_and_non_images() {
        let png = solid_png(32, 32);
        let (out, animated) = super::prepare_emoji(&png, "emoji")
            .await
            .expect("png emoji");
        assert_eq!(out.mime, "image/png");
        assert!(!animated);

        // Minimal valid 2-frame 4x4 GIF.
        let mut gif = Vec::new();
        {
            let mut enc = super::GifEncoder::new(&mut gif);
            enc.set_repeat(super::Repeat::Infinite).expect("repeat");
            for c in [0u8, 255u8] {
                let img = image::RgbaImage::from_pixel(4, 4, image::Rgba([c, c, c, 255]));
                enc.encode_frame(image::Frame::new(img)).expect("frame");
            }
        }
        let (out, animated) = super::prepare_emoji(&gif, "emoji")
            .await
            .expect("gif emoji");
        assert_eq!(out.mime, "image/gif");
        assert!(animated);

        assert!(matches!(
            super::prepare_emoji(b"not an image", "emoji").await,
            Err(MessageError::UnsupportedMedia)
        ));

        let big_sticker = solid_png(513, 64);
        assert!(matches!(
            super::prepare_emoji(&big_sticker, "sticker").await,
            Err(MessageError::TooLarge)
        ));

        let ok_sticker = solid_png(512, 512);
        let (out, animated) = super::prepare_emoji(&ok_sticker, "sticker")
            .await
            .expect("512px sticker");
        assert_eq!((out.width, out.height), (512, 512));
        assert!(!animated);
    }
}
