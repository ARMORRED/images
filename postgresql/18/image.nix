# Image contents, user and runtime configuration of each tier.
{ pkgs, package, tier, version, }:
let
  inherit (pkgs) lib;
  major = lib.versions.major version;

  entrypoint = pkgs.callPackage ./entrypoint.nix { };

  # The one locale of the upstream image beside C and POSIX, at the path where glibc
  # looks for it in every environment.
  locales = pkgs.glibcLocales.override {
    allLocales = false;
    locales = [ "en_US.UTF-8/UTF-8" ];
  };

  # Single programs of packages whose other programs are not needed.
  tools = pkgs.runCommand "postgres-image-tools" { } ''
    install -Dm755 -t $out/bin \
      ${pkgs.glibc.bin}/bin/locale ${pkgs.xz.bin}/bin/xz ${pkgs.zstd.bin}/bin/zstd
    ln -s xz $out/bin/xzcat
    ln -s ${pkgs.mawk}/bin/mawk $out/bin/awk
  '';

  # Filters that initialization scripts written for the upstream image use, and the
  # pager of psql.
  scriptTools = [ pkgs.findutils pkgs.gnugrep pkgs.gnused pkgs.less ];
in {
  # Both tiers have a shell: initdb, archive commands and the entrypoint need it.
  # getBin leaves the manual pages out.
  contents = map lib.getBin ([
    package
    entrypoint
    tools
    pkgs.bashInteractive
    pkgs.coreutils
    pkgs.getent
    pkgs.gzip
    pkgs.nss_wrapper
  ] ++ lib.optionals (tier == "hardened") scriptTools);

  # Directories the server writes to have the sticky bit and are open to every uid, as in
  # the upstream image, so the image also runs with another uid.
  extraCommands = ''
    chmod u+w etc usr usr/share
    mkdir -p docker-entrypoint-initdb.d tmp run/postgresql var/lib/postgresql \
      usr/bin usr/lib/locale usr/share/postgresql
    chmod 1777 tmp run/postgresql var/lib/postgresql
    ln -s ../run var/run
    ln -s ${pkgs.coreutils}/bin/env usr/bin/env
    ln -s ${locales}/lib/locale/locale-archive usr/lib/locale/locale-archive
    ln -s ${package}/share/postgresql/postgresql.conf.sample usr/share/postgresql/

    passwd=$(cat etc/passwd) group=$(cat etc/group)
    rm etc/passwd etc/group
    printf '%s\n' "$passwd" 'postgres:x:999:999:postgres:/var/lib/postgresql:/sbin/nologin' > etc/passwd
    printf '%s\n' "$group" 'postgres:x:999:' > etc/group
    echo 'hosts: files dns' > etc/nsswitch.conf
  '';

  config = {
    Entrypoint = [ "/usr/local/bin/docker-entrypoint.sh" ];
    Cmd = [ "postgres" ];
    ExposedPorts = { "5432/tcp" = { }; };
    Volumes = { "/var/lib/postgresql" = { }; };
    User = "999:999";
    # Fast shutdown: open transactions are aborted, and the data files are flushed.
    StopSignal = "SIGINT";
    Env = [
      "PATH=/usr/local/bin:/bin"
      "LANG=en_US.utf8"
      "PG_MAJOR=${major}"
      "PG_VERSION=${version}"
      "PGDATA=/var/lib/postgresql/${major}/docker"
    ]
    # An empty pager is no pager: the locked tier has none.
      ++ lib.optional (tier == "locked") "PSQL_PAGER=";
    Labels = {
      "org.opencontainers.image.title" = "postgresql";
      "org.opencontainers.image.version" = version;
      "org.opencontainers.image.description" =
        "Hardened PostgreSQL ${version} (${tier} tier)";
      "org.armorred.tier" = tier;
      "org.armorred.base" = "scratch";
    };
  };
}
