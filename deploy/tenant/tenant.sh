#!/bin/sh
# One community, one stack. Makes the files that turn deploy/compose.yml into a tenant that
# shares nothing with another tenant, and runs compose for it.
#
#   tenant.sh new <name> [options]      make tenants/<name>/tenant.env (and secrets/ for pocket-id)
#   tenant.sh env <name>                print the path of the env file
#   tenant.sh compose <name> [args...]  docker compose for that tenant: up -d, ps, logs, down -v
#
# TinyCloud defaults (passkey-only, no Cloudflare, minimal logging, sealed E2EE attachments):
#   --auth passkey|pocket-id    passkey (default) uses built-in passkeys via deploy/compose.passkey.yml
#                               with no Pocket ID container. pocket-id runs Pocket ID.
#   --ingress proxy|tunnel      proxy (default) uses deploy/compose.proxy.yml on a per-tenant
#                               loopback HTTP port (18000+N) behind Caddy/nginx, with no Cloudflare
#                               tunnel. tunnel runs cloudflared.
#   --scan none|clamd           none (default) uses deploy/scan-off.yml (no clamd, for sealed E2EE
#                               attachments). clamd scans plaintext uploads.
#   --logs minimal|standard     minimal (default) uses deploy/compose.nologs.yml (warn level, ring
#                               off, Postgres terse). standard keeps default info logs.
#
# Other options for `new`:
#   --dir DIR           where tenants live; default ./tenants next to this script
#   --prefix P          project name prefix; default tinyserver, so the project is tinyserver-<name>
#   --index N           1 to 250. Picks subnet 10.77.N.0/24, media port 50000+N, HTTP port 18000+N.
#                       Default: derived from the name, then checked against the other tenants in DIR
#   --subnet CIDR       a /24 for the inside network, instead of 10.77.N.0/24. The tunnel is .10
#   --media-port P      instead of 50000+N
#   --http-port P       loopback HTTP port for --ingress proxy, instead of 18000+N
#   --chat-url URL      TINYSERVER_PUBLIC_URL; default https://<name>.example.invalid
#   --auth-url URL      AUTH_PUBLIC_URL (only used with --auth pocket-id)
#   --tunnel-token T    TUNNEL_TOKEN (only used with --ingress tunnel)
#   --ip-header H       TINYSERVER_CLIENT_IP_HEADER for --ingress proxy; default x-real-ip
#
# `new` refuses to reuse a name, a project, a subnet, a media port, an HTTP port, or a database
# name that another tenant in the same directory has.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
deploy_dir=$(cd "$here/.." && pwd)

# A path docker can use. Under Git Bash on Windows that is C:/..., elsewhere it is the path.
hostpath() {
    (cd "$1" && { pwd -W 2>/dev/null || pwd; })
}

die() {
    echo "tenant.sh: $*" >&2
    exit 1
}

random_hex() {
    # $1 bytes as lower case hex, from the kernel, with tools every POSIX system has.
    head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'
}

valid_name() {
    case "$1" in
        '' | *[!a-z0-9-]* | -* | *-) return 1 ;;
    esac
    [ "${#1}" -ge 2 ] && [ "${#1}" -le 24 ] && case "$1" in [0-9]*) return 1 ;; esac
}

value_of() {
    # value_of FILE KEY: the value of KEY=value in an env file
    sed -n "s/^$2=//p" "$1" | head -n 1
}

cmd_new() {
    [ $# -ge 1 ] || die "new needs a name"
    name=$1
    shift
    valid_name "$name" || die "the name is 2 to 24 lower case letters, digits and hyphens, starting with a letter"
    dir="$here/tenants"
    prefix=tinyserver
    index=
    subnet=
    port=
    http_port=
    chat=
    auth_url=
    token=
    auth_mode=passkey
    ingress=proxy
    scan=none
    logs=minimal
    ip_header=x-real-ip
    while [ $# -gt 0 ]; do
        [ $# -ge 2 ] || die "$1 needs a value"
        case "$1" in
            --dir) dir=$2 ;;
            --prefix) prefix=$2 ;;
            --index) index=$2 ;;
            --subnet) subnet=$2 ;;
            --media-port) port=$2 ;;
            --http-port) http_port=$2 ;;
            --chat-url) chat=$2 ;;
            --auth-url) auth_url=$2 ;;
            --tunnel-token) token=$2 ;;
            --auth) auth_mode=$2 ;;
            --ingress) ingress=$2 ;;
            --scan) scan=$2 ;;
            --logs) logs=$2 ;;
            --ip-header) ip_header=$2 ;;
            *) die "unknown option $1" ;;
        esac
        shift 2
    done
    case "$prefix" in
        '' | *[!a-z0-9_-]* | [!a-z0-9]*) die "the prefix is lower case letters, digits, hyphens and underscores" ;;
    esac
    case "$auth_mode" in
        passkey | pocket-id) ;;
        *) die "--auth is passkey or pocket-id" ;;
    esac
    case "$ingress" in
        proxy | tunnel) ;;
        *) die "--ingress is proxy or tunnel" ;;
    esac
    case "$scan" in
        clamd | none) ;;
        *) die "--scan is none or clamd" ;;
    esac
    case "$logs" in
        minimal | standard) ;;
        *) die "--logs is minimal or standard" ;;
    esac
    mkdir -p "$dir"
    dir=$(cd "$dir" && pwd)
    project="$prefix-$name"
    id=$(printf '%s' "$name" | tr - _)

    if [ -z "$index" ]; then
        sum=$(printf '%s' "$name" | cksum | cut -d' ' -f1)
        index=$((sum % 200 + 20))
    fi
    case "$index" in
        '' | *[!0-9]*) die "--index is a number from 1 to 250" ;;
    esac
    [ "$index" -ge 1 ] && [ "$index" -le 250 ] || die "--index is a number from 1 to 250"
    [ -n "$subnet" ] || subnet="10.77.$index.0/24"
    case "$subnet" in
        *.*.*.0/24) ;;
        *) die "--subnet is a /24 ending in .0/24, such as 10.77.40.0/24" ;;
    esac
    base=${subnet%.0/24}
    [ -n "$port" ] || port=$((50000 + index))
    case "$port" in
        '' | *[!0-9]*) die "--media-port is a number" ;;
    esac
    [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || die "--media-port is 1024 to 65535"
    [ -n "$http_port" ] || http_port=$((18000 + index))
    case "$http_port" in
        '' | *[!0-9]*) die "--http-port is a number" ;;
    esac
    [ "$http_port" -ge 1024 ] && [ "$http_port" -le 65535 ] || die "--http-port is 1024 to 65535"
    [ -n "$chat" ] || chat="https://$name.example.invalid"
    if [ "$auth_mode" = pocket-id ]; then
        [ -n "$auth_url" ] || auth_url="https://auth-$name.example.invalid"
    else
        auth_url="https://unused.invalid"
    fi

    target="$dir/$name"
    [ ! -e "$target" ] || die "$target exists; choose another name or remove it"
    for other in "$dir"/*/tenant.env; do
        [ -f "$other" ] || continue
        for key in COMPOSE_PROJECT_NAME TINYSERVER_INSIDE_SUBNET TINYSERVER_MEDIA_PORT TINYSERVER_DB_NAME; do
            case "$key" in
                COMPOSE_PROJECT_NAME) mine=$project ;;
                TINYSERVER_INSIDE_SUBNET) mine=$subnet ;;
                TINYSERVER_MEDIA_PORT) mine=$port ;;
                TINYSERVER_DB_NAME) mine="tenant_$id" ;;
            esac
            [ "$(value_of "$other" "$key")" != "$mine" ] || die "$key $mine is already used by $other"
        done
        if [ "$ingress" = proxy ]; then
            other_http=$(value_of "$other" TINYSERVER_HTTP_PORT)
            [ -z "$other_http" ] || [ "$other_http" != "$http_port" ] || die "TINYSERVER_HTTP_PORT $http_port is already used by $other"
        fi
    done

    mkdir -p "$target/secrets"
    chmod 700 "$target" "$target/secrets"
    if [ "$auth_mode" = pocket-id ]; then
        # The three files deploy/compose.yml mounts as Docker secrets for Pocket ID.
        for secret in oidc_client_secret pocketid_api_key pocketid_encryption_key; do
            random_hex 32 >"$target/secrets/$secret"
            chmod 444 "$target/secrets/$secret"
        done
    fi

    envfile="$target/tenant.env"
    (
        umask 077
        {
            echo "# Tenant $name. Written by tenant.sh. Holds passwords: keep it 0600 and out of version control."
            echo "COMPOSE_PROJECT_NAME=$project"
            echo "TINYSERVER_DB_NAME=tenant_$id"
            echo "TINYSERVER_OWNER_ROLE=${id}_owner"
            echo "TINYSERVER_RUNTIME_ROLE=${id}_runtime"
            echo "TINYSERVER_OWNER_CREATEDB=no"
            echo "POSTGRES_PASSWORD=$(random_hex 32)"
            echo "APP_OWNER_PASSWORD=$(random_hex 32)"
            echo "APP_RUNTIME_PASSWORD=$(random_hex 32)"
            echo "TINYSERVER_MEDIA_HMAC_SECRET=$(random_hex 32)"
            echo "TINYSERVER_INSIDE_SUBNET=$subnet"
            echo "TINYSERVER_TUNNEL_IP=$base.10"
            echo "TINYSERVER_MEDIA_PORT=$port"
            echo "TINYSERVER_SECRETS_DIR=$(hostpath "$target/secrets")"
            echo "TENANT_AUTH=$auth_mode"
            echo "TENANT_INGRESS=$ingress"
            echo "TENANT_SCAN=$scan"
            echo "TENANT_LOGS=$logs"
            echo "TINYSERVER_PUBLIC_URL=$chat"
            echo "AUTH_PUBLIC_URL=$auth_url"
            if [ "$ingress" = proxy ]; then
                echo "TINYSERVER_HTTP_PORT=$http_port"
                echo "TINYSERVER_CLIENT_IP_HEADER=$ip_header"
                echo "TUNNEL_TOKEN=unused"
            elif [ -n "$token" ]; then
                echo "TUNNEL_TOKEN=$token"
            else
                echo "# Set this to the tunnel token for this tenant's hostnames. Compose refuses to start without it."
                echo "TUNNEL_TOKEN="
            fi
            echo "# Calls need the address members reach, and the media port forwarded to this host."
            echo "#TINYSERVER_PUBLIC_IP="
            echo "# Limits. These are the compose defaults; set them to what the plan allows."
            echo "#TINYSERVER_MEM_LIMIT=1g"
            echo "#TINYSERVER_CPUS=2"
            echo "#TINYSERVER_PIDS_LIMIT=512"
            echo "#TINYSERVER_PG_MEM_LIMIT=1g"
            echo "#TINYSERVER_PG_PIDS_LIMIT=256"
            echo "#TINYSERVER_CLAMD_MEM_LIMIT=3g"
        } >"$envfile"
    )
    echo "tenant $name"
    echo "  project   $project"
    echo "  database  tenant_$id   roles ${id}_owner, ${id}_runtime"
    echo "  subnet    $subnet   media port $port"
    if [ "$ingress" = proxy ]; then
        echo "  http      127.0.0.1:$http_port (proxy header $ip_header)"
    else
        echo "  ingress   tunnel"
    fi
    echo "  auth      $auth_mode   scanning $scan   logs $logs"
    echo "  env file  $envfile"
    echo "next:"
    echo "  TENANT_DIR=$dir sh $0 compose $name up -d"
}

tenant_dir() {
    printf '%s' "${TENANT_DIR:-$here/tenants}"
}

cmd_env() {
    [ $# -ge 1 ] || die "env needs a name"
    file="$(tenant_dir)/$1/tenant.env"
    [ -f "$file" ] || die "no tenant $1 in $(tenant_dir)"
    hostpath "$(dirname "$file")" | sed "s|\$|/tenant.env|"
}

cmd_compose() {
    [ $# -ge 1 ] || die "compose needs a name"
    name=$1
    shift
    file="$(tenant_dir)/$name/tenant.env"
    [ -f "$file" ] || die "no tenant $name in $(tenant_dir)"
    project=$(value_of "$file" COMPOSE_PROJECT_NAME)
    [ -n "$project" ] || die "$file has no COMPOSE_PROJECT_NAME"
    # TENANT_COMPOSE_FILES: more compose files, space separated, after deploy/compose.yml.
    base_dir=$(hostpath "$deploy_dir")
    files="-f $base_dir/compose.yml"
    # Existing tenants written before TENANT_AUTH / TENANT_INGRESS / TENANT_LOGS keep their
    # previous compose behaviour when those keys are absent.
    if [ "$(value_of "$file" TENANT_AUTH)" = passkey ]; then
        files="$files -f $base_dir/compose.passkey.yml"
    fi
    if [ "$(value_of "$file" TENANT_INGRESS)" = proxy ]; then
        files="$files -f $base_dir/compose.proxy.yml"
    fi
    if [ "$(value_of "$file" TENANT_SCAN)" = none ]; then
        files="$files -f $base_dir/scan-off.yml"
    fi
    if [ "$(value_of "$file" TENANT_LOGS)" = minimal ]; then
        files="$files -f $base_dir/compose.nologs.yml"
    fi
    for extra in ${TENANT_COMPOSE_FILES:-}; do
        files="$files -f $extra"
    done
    # shellcheck disable=SC2086 # the file list is words by construction
    exec docker compose -p "$project" --env-file "$(hostpath "$(dirname "$file")")/tenant.env" $files "$@"
}

[ $# -ge 1 ] || die "usage: tenant.sh new|env|compose <name> ..."
sub=$1
shift
case "$sub" in
    new) cmd_new "$@" ;;
    env) cmd_env "$@" ;;
    compose) cmd_compose "$@" ;;
    *) die "unknown command $sub; new, env or compose" ;;
esac
