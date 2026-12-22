# Image contents, user and runtime configuration of each tier.
{ pkgs, package, tier, version }: {
  # The hardened tier keeps a shell for debugging; the locked tier ships none.
  contents = [ package pkgs.coreutils ]
    ++ pkgs.lib.optional (tier == "hardened") pkgs.bashInteractive;

  extraCommands = ''
    mkdir -p tmp
    chmod 1777 tmp
  '';

  config = {
    Entrypoint = [ "${package}/bin/memcached" ];
    Cmd = [ "-m" "64" ];
    ExposedPorts = { "11211/tcp" = { }; };
    User = "65534";
    WorkingDir = "/tmp";
    Env = [ "PATH=/bin" "MEMCACHED_VERSION=${version}" ];
    Labels = {
      "org.opencontainers.image.title" = "memcached";
      "org.opencontainers.image.version" = version;
      "org.opencontainers.image.description" =
        "Hardened Memcached ${version} (${tier} tier)";
      "org.armorred.tier" = tier;
      "org.armorred.base" = "scratch";
    };
  };
}
