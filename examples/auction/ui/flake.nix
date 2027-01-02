{
  description = "auction_ui: an example Basecamp app, a sealed-bid auction that keeps its keys with Wardens.";

  inputs = {
    logos-module-builder.url = "github:logos-co/logos-module-builder/c1572d8";
    auction_module.url = "path:..";
  };

  outputs = inputs@{ logos-module-builder, ... }:
    logos-module-builder.lib.mkLogosQmlModule {
      src = ./.;
      configFile = ./metadata.json;
      flakeInputs = inputs;
    };
}
