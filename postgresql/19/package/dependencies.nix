# Libraries PostgreSQL links, rebuilt with the hardening profile. Each one links the
# rebuilt version of the others, so the image holds one copy of OpenSSL and of Kerberos.
{ hardenDep, imageOpenssl, zlib, lz4, zstd, icu, readline, libxml2, libxslt
, imageKrb5, cyrus_sasl, openldap, liburing, }:
let
  hardened = {
    openssl = hardenDep imageOpenssl;
    zlib = hardenDep zlib;
    lz4 = hardenDep lz4;
    zstd = hardenDep zstd;
    icu = hardenDep icu;
    readline = hardenDep readline;
    libxml2 = hardenDep libxml2;
    libxslt = hardenDep (libxslt.override { inherit (hardened) libxml2; });
    libkrb5 = hardenDep (imageKrb5.override { inherit (hardened) openssl; });
    openldap = hardenDep (openldap.override {
      inherit (hardened) openssl;
      # cyrus-sasl does not compile with Clang: it keeps the default compiler.
      cyrus_sasl = cyrus_sasl.override { inherit (hardened) openssl libkrb5; };
    });
    liburing = hardenDep liburing;
  };
in hardened
