# Image contents, user and runtime configuration of each tier.
{ pkgs, nginx, tier, version }:
let
  nginxConf = pkgs.replaceVars ./config/nginx.conf {
    mimeTypes = "${nginx}/conf/mime.types";
  };

  webRoot = pkgs.runCommand "nginx-web-root" { } ''
    install -Dm644 ${./config/index.html} $out/var/www/html/index.html
  '';
in {
  # The hardened tier keeps a shell for debugging; the locked tier ships none.
  contents = [ nginx pkgs.coreutils webRoot ]
    ++ pkgs.lib.optional (tier == "hardened") pkgs.bashInteractive;

  extraCommands = ''
    mkdir -p tmp
    chmod 1777 tmp
  '';

  config = {
    Entrypoint = [ "${nginx}/bin/nginx" ];
    Cmd = [ "-c" "${nginxConf}" "-g" "daemon off;" ];
    ExposedPorts = { "8080/tcp" = { }; };
    User = "65534";
    WorkingDir = "/var/www/html";
    Env = [ "PATH=/bin" "NGINX_VERSION=${version}" ];
    Labels = {
      "org.opencontainers.image.title" = "nginx";
      "org.opencontainers.image.version" = version;
      "org.opencontainers.image.description" =
        "Hardened Nginx ${version} (${tier} tier)";
      "org.armorred.tier" = tier;
      "org.armorred.base" = "scratch";
    };
  };
}
