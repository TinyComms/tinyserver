#!/bin/sh
# Deploy any tinyserver git ref (branch, commit, or origin/main) to a dedicated staging host.
# Never touches the production community host or tinyserver-community-deployed.
#
#   deploy/staging-deploy.sh [options] [REF]
#
# Options:
#   REF                   Git ref or SHA to deploy (default: HEAD)
#   --host HOST           SSH destination (or TINYSERVER_STAGING_HOST in env / deploy/.staging.env)
#   --dir DIR             Base directory on staging host (or TINYSERVER_STAGING_DIR)
#   --tenant NAME         Tenant name under <dir>/tenants (default: staging, or TINYSERVER_STAGING_TENANT)
#   --init                Create the passkey-only staging tenant if it does not exist yet
#   --chat-url URL        TINYSERVER_PUBLIC_URL for --init (e.g. https://staging.example.org)
#   --media-port PORT     UDP/TCP media port for --init (default: 50001)
#   --http-port PORT      Loopback HTTP port for --init (default: 18001)
#   --public-ip IP        TINYSERVER_PUBLIC_IP for --init (optional; enables call media)
#   --lan-ip IP           TINYSERVER_LAN_IP for --init (optional)
#   --build               Skip GHCR pull and build the image with BuildKit on the staging host
#   --dry-run             Print the plan without changing anything on the host
#
# Optional untracked deploy/.staging.env (gitignored) can set:
#   TINYSERVER_STAGING_HOST=...
#   TINYSERVER_STAGING_DIR=...
#   TINYSERVER_STAGING_TENANT=staging
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)

die() { echo "staging-deploy: $*" >&2; exit 2; }

if [ -f "$here/.staging.env" ]; then
    # shellcheck disable=SC1091
    . "$here/.staging.env"
fi

host=${TINYSERVER_STAGING_HOST:-}
dir=${TINYSERVER_STAGING_DIR:-}
tenant=${TINYSERVER_STAGING_TENANT:-staging}
ref=HEAD
init=0
chat_url=
media_port=50001
http_port=18001
public_ip=
lan_ip=
force_build=0
dry_run=0

while [ $# -gt 0 ]; do
    case "$1" in
        --host) [ $# -ge 2 ] || die "--host needs a value"; host=$2; shift 2 ;;
        --dir) [ $# -ge 2 ] || die "--dir needs a value"; dir=$2; shift 2 ;;
        --tenant) [ $# -ge 2 ] || die "--tenant needs a value"; tenant=$2; shift 2 ;;
        --init) init=1; shift ;;
        --chat-url) [ $# -ge 2 ] || die "--chat-url needs a value"; chat_url=$2; shift 2 ;;
        --media-port) [ $# -ge 2 ] || die "--media-port needs a value"; media_port=$2; shift 2 ;;
        --http-port) [ $# -ge 2 ] || die "--http-port needs a value"; http_port=$2; shift 2 ;;
        --public-ip) [ $# -ge 2 ] || die "--public-ip needs a value"; public_ip=$2; shift 2 ;;
        --lan-ip) [ $# -ge 2 ] || die "--lan-ip needs a value"; lan_ip=$2; shift 2 ;;
        --build) force_build=1; shift ;;
        --dry-run) dry_run=1; shift ;;
        -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        --*) die "unknown option: $1" ;;
        *) ref=$1; shift ;;
    esac
done

[ -n "$host" ] || die "missing staging host: pass --host HOST or set TINYSERVER_STAGING_HOST"
[ -n "$dir" ] || die "missing staging dir: pass --dir DIR or set TINYSERVER_STAGING_DIR"
printf '%s\n' "$dir" | grep -Eq '^/[A-Za-z0-9._/-]+$' || die "--dir must be a plain absolute path"
printf '%s\n' "$tenant" | grep -Eq '^[a-z][a-z0-9-]{1,23}$' || die "--tenant must be 2..24 lowercase letters, digits, or hyphens"
if [ "$init" -eq 1 ] && [ -z "$chat_url" ]; then
    die "--init requires --chat-url https://..."
fi

# Guardrail: refuse to deploy directly into the production community host + dir from AGENTS.md.
if [ -f "$root/AGENTS.md" ]; then
    prod_host=$(sed -n 's/^Community host: `\([^`]*\)`.*/\1/p' "$root/AGENTS.md" | head -1)
    prod_dir=$(sed -n 's/^Community dir: `\([^`]*\)`.*/\1/p' "$root/AGENTS.md" | head -1)
    host_bare=${host#*@}
    if [ -n "$prod_host" ] && [ -n "$prod_dir" ] && [ "$host_bare" = "$prod_host" ] && [ "$dir" = "$prod_dir" ]; then
        die "refusing to target the production community path ($prod_host:$prod_dir); use a separate staging dir or host"
    fi
fi

git() { command git -C "$root" "$@"; }
sha=$(git rev-parse -q --verify "$ref^{commit}") || die "ref not found: $ref"
short=$(git rev-parse --short=7 "$sha")
subject=$(git log -1 --format='%s' "$sha")
ghcr_image="ghcr.io/tinycomms/tinyserver:$sha"

echo "tinyserver staging deploy"
echo "  ref     $ref -> $short ($subject)"
echo "  target  $host:$dir (tenant: $tenant)"
echo "  image   $ghcr_image $( [ "$force_build" -eq 1 ] && echo '(build locally)' || echo '(pull, fallback build)' )"
if [ "$init" -eq 1 ]; then
    echo "  init    url=$chat_url http=127.0.0.1:$http_port media=$media_port"
fi

if [ "$dry_run" -eq 1 ]; then
    echo "dry run: nothing was changed."
    exit 0
fi

cssh=${SSH:-ssh}
[ -n "${SSH:-}" ] || [ ! -x /c/Windows/System32/OpenSSH/ssh.exe ] || cssh=/c/Windows/System32/OpenSSH/ssh.exe

archive() { command git -C "$root" -c core.autocrlf=false archive --format=tar "$sha"; }

remote_script=$(cat <<EOF
set -eu
mkdir -p '$dir' '$dir/tenants'
rm -rf '$dir/src-new'
mkdir -p '$dir/src-new'
tar -xf - -C '$dir/src-new'

image_ready=0
if [ '$force_build' = 0 ]; then
    if docker pull -q '$ghcr_image' 2>/dev/null; then
        docker tag '$ghcr_image' 'tinyserver:staging-$short'
        image_ready=1
    else
        echo "GHCR pull unavailable for $ghcr_image; building with BuildKit on host..."
    fi
fi
if [ "\$image_ready" = 0 ]; then
    DOCKER_BUILDKIT=1 docker build -q -t 'tinyserver:staging-$short' -f '$dir/src-new/Dockerfile' '$dir/src-new'
fi
docker tag 'tinyserver:staging-$short' 'tinyserver:local'

rm -rf '$dir/src-prev'
if [ -d '$dir/src' ]; then
    mv '$dir/src' '$dir/src-prev'
fi
mv '$dir/src-new' '$dir/src'

export TENANT_DIR='$dir/tenants'
env_file="$dir/tenants/$tenant/tenant.env"
if [ ! -f "\$env_file" ]; then
    if [ '$init' != 1 ]; then
        echo "staging tenant '$tenant' does not exist at \$env_file; re-run with --init --chat-url https://..." >&2
        exit 3
    fi
    sh '$dir/src/deploy/tenant/tenant.sh' new '$tenant' \
        --dir '$dir/tenants' \
        --chat-url '$chat_url' \
        --media-port '$media_port' \
        --http-port '$http_port' \
        --auth passkey \
        --ingress proxy \
        --scan none \
        --logs standard
    if [ -n '$public_ip' ]; then
        sed -i "s|^TINYSERVER_PUBLIC_IP=.*|TINYSERVER_PUBLIC_IP=$public_ip|" "\$env_file"
        grep -q '^TINYSERVER_PUBLIC_IP=' "\$env_file" || printf 'TINYSERVER_PUBLIC_IP=%s\n' '$public_ip' >> "\$env_file"
    fi
    if [ -n '$lan_ip' ]; then
        sed -i "s|^TINYSERVER_LAN_IP=.*|TINYSERVER_LAN_IP=$lan_ip|" "\$env_file"
        grep -q '^TINYSERVER_LAN_IP=' "\$env_file" || printf 'TINYSERVER_LAN_IP=%s\n' '$lan_ip' >> "\$env_file"
    fi
fi
# Docker Compose 2.40+ eagerly checks nested :? fallbacks even when AUTH_PUBLIC_URL is set.
if ! grep -q '^TINYAUTH_PUBLIC_URL=' "\$env_file"; then
    auth_val=\$(sed -n 's/^AUTH_PUBLIC_URL=//p' "\$env_file" | head -1)
    printf 'TINYAUTH_PUBLIC_URL=%s\n' "\${auth_val:-https://unused.invalid}" >> "\$env_file"
fi

sh '$dir/src/deploy/tenant/tenant.sh' compose '$tenant' up -d --no-build --remove-orphans
sh '$dir/src/deploy/tenant/tenant.sh' compose '$tenant' ps

port=\$(sed -n 's/^TINYSERVER_HTTP_PORT=//p' "\$env_file" | head -1)
port=\${port:-18001}
ok=0
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    if health=\$(curl -fsS --max-time 2 "http://127.0.0.1:\$port/health" 2>/dev/null); then
        echo "health (127.0.0.1:\$port): \$health"
        ok=1
        break
    fi
    sleep 1
done
if [ "\$ok" != 1 ]; then
    echo "health check did not answer on 127.0.0.1:\$port" >&2
    sh '$dir/src/deploy/tenant/tenant.sh' compose '$tenant' logs --tail 60 tinyserver || true
    exit 1
fi

invite=\$(sh '$dir/src/deploy/tenant/tenant.sh' compose '$tenant' exec -T tinyserver cat /bootstrap/owner-invite 2>/dev/null || true)
if [ -n "\$invite" ]; then
    echo "owner invite (single-use):"
    printf '%s\n' "\$invite"
fi
EOF
)

archive | $cssh "$host" "$remote_script"
echo "Staging tenant '$tenant' on $host is running $short."
