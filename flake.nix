{
  description = "Shared MCP and auth libraries for Smithy-backed Rust and React apps";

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
      self,
      nixpkgs,
      rust-overlay,
      crane,
    }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-darwin"
      ];
      forAllSystems =
        f:
        lib.genAttrs systems (
          system:
          let
            pkgs = nixpkgs.legacyPackages.${system}.extend rust-overlay.overlays.default;
            toolchain = pkgs.rust-bin.stable."1.99.1".minimal.override {
              extensions = [
                "clippy"
                "rustfmt"
                "rust-src"
              ];
            };
            craneLib = (crane.mkLib pkgs).overrideToolchain toolchain;
          in
          f {
            inherit
              pkgs
              toolchain
              craneLib
              ;
          }
        );
    in
    {
      checks = forAllSystems (
        { craneLib, ... }:
        let
          commonArgs = {
            pname = "loom";
            version = "0.1.0";
            strictDeps = true;
            src = craneLib.cleanCargoSource ./.;
          };
          cargoArtifacts = craneLib.buildDepsOnly commonArgs;
        in
        {
          tests = craneLib.cargoTest (
            commonArgs
            // {
              inherit cargoArtifacts;
              doInstallCargoArtifacts = false;
            }
          );
          clippy = craneLib.cargoClippy (
            commonArgs
            // {
              inherit cargoArtifacts;
              cargoClippyExtraArgs = "--all-targets -- --deny warnings";
              doInstallCargoArtifacts = false;
            }
          );
          fmt = craneLib.cargoFmt {
            inherit (commonArgs) pname version src;
            doInstallCargoArtifacts = false;
          };
        }
      );

      devShells = forAllSystems (
        { pkgs, toolchain, ... }:
        {
          default = pkgs.mkShell {
            packages = [ toolchain ];
          };
        }
      );
    };
}
