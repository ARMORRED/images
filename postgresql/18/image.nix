# Image contents, user and runtime configuration of each tier.
{ pkgs, package, tier, version, }:
let
  inherit (pkgs) lib;
  major = lib.versions.major version;

  entrypoint = pkgs.callPackage ./entrypoint.nix { inherit tier; };

  # No tier has loadable builtins: the upstream image has none, and they add sockets and
  # other system calls to the shell. The locked shell also opens no network connection
  # (/dev/tcp). initdb and the entrypoint need a shell.
  shell = (if tier == "locked" then
    pkgs.bashNonInteractive.overrideAttrs (old: {
      configureFlags = (old.configureFlags or [ ])
        ++ [ "--disable-net-redirections" ];
    })
  else
    pkgs.bashInteractive).overrideAttrs (old: {
      # Before the debug output is split off: it would keep links to the builtins.
      postInstall = (old.postInstall or "") + ''
        rm -r $out/lib/bash
      '';
    });

  # The one locale of the upstream image beside C and POSIX, at the path where glibc
  # looks for it in every environment.
  locales = pkgs.glibcLocales.override {
    allLocales = false;
    locales = [ "en_US.UTF-8/UTF-8" ];
  };

  # Single programs of packages whose other programs are not needed.
  # The scripts of the gzip package name another shell: the locked tier takes the program
  # and has gunzip and zcat of its own.
  tools = pkgs.runCommand "postgres-image-tools" { }
    (lib.optionalString (tier == "locked") ''
      install -Dm755 -t $out/bin ${pkgs.gzip}/bin/gzip
      printf '#!/bin/sh\nexec gzip -d "$@"\n' > $out/bin/gunzip
      printf '#!/bin/sh\nexec gzip -cd "$@"\n' > $out/bin/zcat
      chmod 755 $out/bin/gunzip $out/bin/zcat
    '' + ''
      install -Dm755 -t $out/bin \
        ${pkgs.glibc.bin}/bin/locale ${pkgs.xz.bin}/bin/xz ${pkgs.zstd.bin}/bin/zstd
      ln -s xz $out/bin/xzcat
      ln -s ${pkgs.mawk}/bin/mawk $out/bin/awk
    '');

  # Filters that initialization scripts written for the upstream image use, and the
  # pager of psql.
  scriptTools = [ pkgs.findutils pkgs.gnugrep pkgs.gnused pkgs.less ];
in {
  # Both tiers have a shell: initdb and the entrypoint need it.
  # getBin leaves the manual pages out.
  contents = map lib.getBin ([
    package
    entrypoint
    tools
    shell
    pkgs.coreutils
    pkgs.getent
    pkgs.nss_wrapper
  ] ++ lib.optionals (tier == "hardened") ([ pkgs.gzip ] ++ scriptTools));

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
