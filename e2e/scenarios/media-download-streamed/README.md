# A media download is streamed, never held whole

Run `sh e2e/scenarios/media-download-streamed/run.sh` with both
`TEST_DATABASE_URL_MIGRATE` and `TEST_DATABASE_URL` pointing to an owned disposable
Postgres 17 service, initialized with `docker/postgres/init/01-roles.sh`. The owner role
needs CREATEDB. Each test creates and destroys its own uniquely named database and writes
only under its own directory in the temporary directory. No existing server or community
database is used.

The driver calls the real router with three tests of `crates/api/tests/messages.rs`. On the
base server each fails; with the change each passes.

- `a_download_is_sent_in_pieces_so_no_buffer_holds_the_whole_file` uploads a 262,044 byte
  text file and steps through the body of `GET /v1/media/{id}`. No piece may be over 64 KiB,
  the pieces in order are the file, and `Content-Length` is said. On the base server the first
  piece is the whole file, because `open_attachment` read it with `std::fs::read`.
- `a_download_waiting_at_its_file_leaves_the_runtime_running` replaces the stored file with a
  named pipe and downloads on a one-thread runtime while a second task counts how often it
  gets to run. The thread at the other end of the pipe holds it for 300 ms. On the base server
  nothing runs in that time, because the read sat on the runtime's own thread.
- `an_upload_waiting_at_its_file_leaves_the_runtime_running` puts a named pipe where a sealed
  upload names its own id, so the server's write waits for 300 ms, and takes the same count.
  On the base server nothing runs in that time, because `std::fs::write` sat on the runtime's
  own thread.

The two pipe tests exist on Unix only (they use `mkfifo`), so the driver needs a Unix host.
This is API integration evidence. It does not certify a released tinyclient on any platform:
no released client sends anything a streamed answer changes, and an older client reads the
same `200`, `Content-Type`, `Content-Disposition`, `Content-Length` and bytes as before.
Nothing here measures the memory of a running container under many downloads; the bound is
read from the code, one 64 KiB piece per download. Do not post an aggregate `e2e-proof` from
this driver.
