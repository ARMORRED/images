# Arguments each tier passes to package/default.nix. hardened keeps every feature of
# the upstream image; locked turns off features that few deployments need.
{
  hardened = { };
  locked = { };
}
