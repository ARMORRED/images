# Entrypoint scripts of docker.io/library/postgres, adapted to an image that runs as
# postgres from the start and has no util-linux. MIT licence: the notice is in the image.
# The locked tier adds the settings and checks of locked/.
{ lib, fetchurl, runCommand, tier }:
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
in runCommand "postgres-docker-entrypoint" { } (''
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
'' + lib.optionalString (tier == "locked") ''
  install -Dm644 ${./locked/pg_hba.conf} $out/etc/armorred/pg_hba.conf
  install -Dm644 ${./locked/settings.sh} $out/usr/local/lib/armorred/settings.sh

  substituteInPlace $bin/docker-entrypoint.sh --replace-fail \
    'set -Eeo pipefail' \
    $'set -Eeo pipefail\n. /usr/local/lib/armorred/settings.sh'

  substituteInPlace $bin/docker-entrypoint.sh --replace-fail \
    $'docker_verify_minimum_env() {\n' \
    $'docker_verify_minimum_env() {\n\tarmorred_verify_authentication\n'

  # The programs --single and --boot take that option first: they get no settings.
  substituteInPlace $bin/docker-entrypoint.sh --replace-fail \
    $'\t\tdocker_setup_env\n\t\t# setup data directories' \
    $'\t\tdocker_setup_env\n\t\tcase "''${2:-}" in --single | --boot) ;; *) armorred_options=("''${@:2}"); set -- postgres "''${armorred_settings[@]}" "''${@:2}" ;; esac\n\t\t# setup data directories'

    # After the initialisation and its scripts, which may write access rules and settings.
    substituteInPlace $bin/docker-entrypoint.sh --replace-fail \
      $'\t\tunset "''${!POSTGRES_@}"' \
      $'\t\tcase "''${2:-}" in --single | --boot) ;; *) armorred_verify_ignored_rules "''${armorred_options[@]}"; armorred_verify_ignored_settings "''${armorred_options[@]}" ;; esac\n\t\tunset "''${!POSTGRES_@}"'

    # The temporary server of docker-ensure-initdb.sh runs with the settings too.
    substituteInPlace $bin/docker-ensure-initdb.sh --replace-fail \
      $'docker_setup_env\n' \
      $'docker_setup_env\nset -- postgres "''${armorred_settings[@]}" "''${@:2}"\n'
    substituteInPlace $bin/docker-ensure-initdb.sh --replace-fail \
      $'\tdocker_verify_minimum_env\n' \
      $'\tdocker_verify_minimum_env\n\tarmorred_verify_certificate "$@"\n'

  substituteInPlace $bin/docker-entrypoint.sh --replace-fail \
    $'\t\t\tdocker_verify_minimum_env\n' \
    $'\t\t\tdocker_verify_minimum_env\n\t\t\tarmorred_verify_certificate "$@"\n'
'')
