#!/usr/bin/env bash
# Runs the baseline: embedded stores, PostgreSQL and a three-node etcd
# cluster in docker, and Kontor's engine, in durable and memory modes.
#
#   bench/baseline/run.sh <data dir on the disk to measure> <rows>...
#
# Server data directories are bind-mounted from <data dir>, so every store
# writes to the same device. In memory mode the servers run with fsync off.
set -euo pipefail
data=$(realpath "$1")
shift
here=$(cd "$(dirname "$0")" && pwd)
net=kontor-bench
stop() {
  docker rm -f kb-pg kb-e1 kb-e2 kb-e3 >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
}
start() {
  local mode=$1
  stop
  # Containers write as mapped users; delete their files from inside one.
  if [ -d "$data/srv" ]; then
    docker run --rm -v "$data/srv:/x" --entrypoint sh postgres:17 -c 'rm -rf /x/*'
  fi
  mkdir -p "$data/srv"/{pg,e1,e2,e3}
  docker network create "$net" >/dev/null
  local pgflags=() etcdflags=()
  if [ "$mode" = memory ]; then
    pgflags=(-c fsync=off -c synchronous_commit=off -c full_page_writes=off)
    etcdflags=(--unsafe-no-fsync)
  fi
  docker run -d --name kb-pg --network "$net" -p 127.0.0.1:55432:5432 \
    -e POSTGRES_PASSWORD=bench -e PGDATA=/data/pgdata \
    -v "$data/srv/pg:/data" postgres:17 "${pgflags[@]}" >/dev/null
  local cluster=e1=http://kb-e1:2380,e2=http://kb-e2:2380,e3=http://kb-e3:2380
  for i in 1 2 3; do
    docker run -d --name "kb-e$i" --network "$net" -p "127.0.0.1:2379$i:2379" \
      -v "$data/srv/e$i:/data" gcr.io/etcd-development/etcd:v3.6.6 \
      etcd --name "e$i" --data-dir /data \
        --listen-client-urls http://0.0.0.0:2379 \
        --advertise-client-urls "http://127.0.0.1:2379$i" \
        --listen-peer-urls http://0.0.0.0:2380 \
        --initial-advertise-peer-urls "http://kb-e$i:2380" \
        --initial-cluster "$cluster" --initial-cluster-state new \
        --quota-backend-bytes 8589934592 "${etcdflags[@]}" >/dev/null
  done
  for _ in $(seq 60); do
    if docker exec kb-pg pg_isready -U postgres >/dev/null 2>&1 &&
       docker exec kb-e1 etcdctl --command-timeout=2s \
         --endpoints=http://kb-e1:2379,http://kb-e2:2379,http://kb-e3:2379 \
         endpoint health >/dev/null 2>&1; then
      return
    fi
    sleep 1
  done
  echo "servers did not start" >&2
  exit 1
}
trap stop EXIT
(cd "$here" && cargo build --release -q)
for mode in durable memory; do
  start "$mode"
  "$here/target/release/kontor-baseline" --servers "$data" "$mode" "$@"
done
