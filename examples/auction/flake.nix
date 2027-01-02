{
  description = "auction_module: a sealed-bid auction that keeps its keys with Wardens, as a Logos Core module.";

  inputs = {
    logos-module-builder.url = "github:logos-co/logos-module-builder/0.3.1";
    # The revision that wardens_module has. Only the contract is used, for the typed client.
    lez_core.url = "github:logos-blockchain/logos-execution-zone-module/5abb440364b73549b4c1787f6a3affd9f654f629";
  };

  outputs = inputs@{ logos-module-builder, ... }:
    logos-module-builder.lib.mkLogosModule {
      src = ./.;
      configFile = ./metadata.json;
      flakeInputs = inputs;
      # The builder copies only this directory. The crate also needs the auction's rules and the libraries of Wardens, at
      # the paths that they have in this repository.
      rustEnv.preUnpack = ''
        mkdir -p module program
        cp -r ${../../module/rust-lib} module/rust-lib
        cp -r ${../../program/auction} program/auction
        chmod -R u+w module program
      '';
    };
}
