{
  description = "wardens_ui: the Basecamp app of wardens_module.";

  inputs = {
    logos-module-builder.url = "github:logos-co/logos-module-builder/c1572d8";
    # To build with the module next to it: --override-input wardens_module path:../module
    wardens_module.url = "github:marclawclaw/wardens?dir=module";
  };

  outputs = inputs@{ logos-module-builder, ... }:
    logos-module-builder.lib.mkLogosQmlModule {
      src = ./.;
      configFile = ./metadata.json;
      flakeInputs = inputs;
    };
}
