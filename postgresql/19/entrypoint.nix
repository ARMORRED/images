# Entrypoint scripts of docker.io/library/postgres, adapted to an image that runs as
# postgres from the start and has no util-linux. MIT licence: the notice is in the image.
{ fetchurl, runCommand }:
let
  upstream = name: hash:
    fetchurl {
      url =
        "https://raw.githubusercontent.com/docker-library/postgres/5f4fd2610c1a678ef1bc7ec2962e39f32d895387/${name}";
      inherit hash;
    };
  entrypoint = upstream "docker-entrypoint.sh"
    "sha256-j4ycz49wQPfTST9ODTxALbnuzBoy4DzvBNo+Qp90LHA=";
  ensureInitdb = upstream "docker-ensure-initdb.sh"
    "sha256-kireayOjEuZQIzSbNuhzdSsV/ziuTArkYddEUeEE8xI=";
  licence =
    upstream "LICENSE" "sha256-h//SxF4/kM+jQHtcQO+DM+h8PodeSJX4tk33WBmN6vw=";
in runCommand "postgres-docker-entrypoint" { } ''
  bin=$out/usr/local/bin
  install -Dm755 ${entrypoint} $bin/docker-entrypoint.sh
  install -Dm755 ${ensureInitdb} $bin/docker-ensure-initdb.sh
  ln -s docker-ensure-initdb.sh $bin/docker-enforce-initdb.sh
  install -Dm644 ${licence} $out/usr/share/doc/docker-library-postgres/LICENSE

  # Names the licence in the modified script.
  sed -i '2i # Copyright (c) 2014, Docker PostgreSQL Authors. MIT licence, modified:\n# see /usr/share/doc/docker-library-postgres/LICENSE.' \
    $bin/docker-entrypoint.sh

  # Root is refused: the image has no gosu to leave it.
  substituteInPlace $bin/docker-entrypoint.sh --replace-fail \
    'local user; user="$(id -u)"' \
    'local user; user="$(id -u)"
  if [ "$user" = 0 ]; then
    echo >&2 "error: this image does not run as root; remove the user option or set it to a non-root uid"
    exit 1
  fi'

  # /run/postgresql belongs to root in the image, and is writable by every user.
  substituteInPlace $bin/docker-entrypoint.sh --replace-fail \
    'chmod 03775 /run/postgresql || :' \
    '[ ! -O /run/postgresql ] || chmod 03775 /run/postgresql || :'

  # mountpoint is not in the image; the awk test beside it covers every kind of mount.
  substituteInPlace $bin/docker-entrypoint.sh --replace-fail \
    $'mountpoint -q /var/lib/postgresql/data \\\n\t\t\t|| awk' \
    'awk'
''
