{
  description = "sealed_letter_ui: an example Basecamp app that keeps its keys with Wardens.";

  inputs = {
    logos-module-builder.url = "github:logos-co/logos-module-builder/c1572d8";
    # To build with the module next to it: --override-input wardens_module path:../../module
    wardens_module.url = "github:marclawclaw/wardens?dir=module";
  };

  outputs = inputs@{ logos-module-builder, wardens_module, ... }:
    let
      # The builder asks a module's flake for the modules that it needs, and finds them by the names of its inputs.
      # chat_module's flake does not say, and has delivery_module under another name. Without this, `nix run` starts
      # Basecamp without it.
      chat_module = wardens_module.inputs.chat_module;
      named = chat_module // {
        config.dependencies = [ "delivery_module" ];
        inputs = chat_module.inputs // { delivery_module = chat_module.inputs.logos-delivery-module; };
      };
      whole = wardens_module // { inputs = wardens_module.inputs // { chat_module = named; }; };
    in
    logos-module-builder.lib.mkLogosQmlModule {
      src = ./.;
      configFile = ./metadata.json;
      flakeInputs = inputs // { wardens_module = whole; };
    };
}
