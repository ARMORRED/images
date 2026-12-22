# Arguments each tier passes to package/default.nix. hardened keeps every feature of
# the upstream image; locked turns off features that few deployments need.
{
  hardened = { };

  locked = {
    withSasl = false; # SASL authentication; drops cyrus-sasl
    withExtstore = false; # storage of values on disk
    withProxy = false; # protocol proxy; drops the Lua interpreter
  };
}
