{
  description = "wardens_module: a warden as a Logos Core module.";

  inputs = {
    logos-module-builder.url = "github:logos-co/logos-module-builder/0.3.1";
    # Of the dependencies only the contracts are used, for the typed clients.
    chat_module.url = "github:logos-co/logos-chat-module/v0.4.1";
    # The commit after this one depends on blockchain_module, which a warden has no use for.
    lez_core.url = "github:logos-blockchain/logos-execution-zone-module/5abb440364b73549b4c1787f6a3affd9f654f629";
  };

  outputs = inputs@{ logos-module-builder, ... }:
    logos-module-builder.lib.mkLogosModule {
      src = ./.;
      configFile = ./metadata.json;
      flakeInputs = inputs;
    };
}
