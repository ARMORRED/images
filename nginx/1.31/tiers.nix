# Arguments each tier passes to package/default.nix. hardened keeps every feature of
# the upstream image; locked turns off features that few deployments need.
{
  hardened = { };

  locked = {
    withStream = false; # TCP and UDP proxy
    withXslt = false; # XML transformation; drops libxml2 and libxslt
    withDav = false; # writing files over HTTP
    withMail = false; # IMAP, POP3 and SMTP proxy
    withControlApi =
      false; # reading and reloading the configuration over a socket
  };
}
