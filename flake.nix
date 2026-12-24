{
  description = "Sign-in and an MCP endpoint for small Rust servers";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
  };

  outputs =
    {
      nixpkgs,
      rust-overlay,
      crane,
      ...
    }:
    let
      inherit (nixpkgs) lib;
      forSystems =
        f:
        lib.genAttrs [
          "x86_64-linux"
          "aarch64-linux"
          "aarch64-darwin"
        ] (system: f (nixpkgs.legacyPackages.${system}.extend rust-overlay.overlays.default));
      toolchain =
        pkgs:
        pkgs.rust-bin.stable."1.99.1".minimal.override {
          extensions = [
            "clippy"
            "rustfmt"
            "rust-src"
          ];
        };
    in
    {
      # tests runs every test and the examples in the documentation; doc refuses
      # a broken link in it.
      checks = forSystems (
        pkgs:
        let
          craneLib = (crane.mkLib pkgs).overrideToolchain toolchain;
          commonArgs = {
            pname = "eyelet";
            inherit ((lib.importTOML ./Cargo.toml).workspace.package) version;
            strictDeps = true;
            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [
                ./Cargo.toml
                ./Cargo.lock
                ./clippy.toml
                ./crates
              ];
            };
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = [ pkgs.sqlite ];
            env.LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
          };
          shared = commonArgs // {
            cargoArtifacts = craneLib.buildDepsOnly commonArgs;
            doInstallCargoArtifacts = false;
          };
        in
        {
          tests = craneLib.cargoTest shared;
          clippy = craneLib.cargoClippy (
            shared // { cargoClippyExtraArgs = "--all-targets -- --deny warnings"; }
          );
          doc = craneLib.cargoDoc (
            shared
            // {
              cargoDocExtraArgs = "--no-deps";
              env = commonArgs.env // {
                RUSTDOCFLAGS = "--deny warnings";
              };
            }
          );
          fmt = craneLib.cargoFmt {
            inherit (commonArgs) pname version src;
          };
        }
      );

      devShells = forSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            (toolchain pkgs)
            pkgs.pkg-config
            pkgs.sqlite
          ];
        };
      });
    };
}
