# Arguments each tier passes to package/default.nix. hardened keeps every feature of
# the upstream image; locked turns off the features below to remove their attack surface.
{
  hardened = { };

  locked = {
    withStream = false; # second proxy for any TCP and UDP protocol, with its own parsers
    withXslt = false; # XML parser and transformation language: libxml2, libxslt
    withDav = false; # lets clients write files
  };
}
