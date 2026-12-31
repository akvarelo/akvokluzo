{
  description = "Akvokluzo - firewall rules checked against syslog (and NetFlow)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in
      {
        devShells.default = pkgs.mkShell {
          packages = with pkgs; [ go gopls gotools go-tools golangci-lint jq ];
          shellHook = ''
            export GOPATH="''${XDG_CACHE_HOME:-$HOME/.cache}/akvokluzo/go"
            export GOBIN="$GOPATH/bin"
            export PATH="$GOBIN:$PATH"
          '';
        };

        # Container image without Docker: nix build .#image, then
        # docker load < result.
        packages.image = pkgs.dockerTools.buildLayeredImage {
          name = "akvokluzo";
          tag = "local";
          contents = [ self.packages.${system}.default pkgs.cacert ];
          # /vector: a new volume there takes this owner, so the Vector
          # config can be written as non-root.
          fakeRootCommands = ''
            mkdir -p data vector && chown 65532:65532 data vector
          '';
          config = {
            Entrypoint = [ "/bin/akvokluzo" ];
            Cmd = [ "-db" "/data/akvokluzo.db" ];
            User = "65532:65532";
            Env = [ "PATH=/bin" "SSL_CERT_FILE=/etc/ssl/certs/ca-bundle.crt" ];
            ExposedPorts."8091/tcp" = { };
          };
        };

        packages.default = pkgs.buildGoModule {
          pname = "akvokluzo";
          version = "0.1.0";
          src = ./.;
          vendorHash = "sha256-2yZlYaMU5vCk/64xqLLlLkXV98K33nNinpWPfzQE/AY=";
          subPackages = [ "cmd/akvokluzo" ];
          ldflags = [ "-s" "-w" "-X main.version=0.1.0-${self.shortRev or self.dirtyShortRev or "dev"}" ];
          meta = {
            description = "Firewall rules checked against syslog and NetFlow";
            license = pkgs.lib.licenses.mit;
            mainProgram = "akvokluzo";
          };
        };
      });
}
