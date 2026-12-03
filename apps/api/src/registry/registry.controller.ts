import { Controller, Get, Inject } from "@nestjs/common";
import { RegistryService } from "./registry.service.js";

@Controller("registry")
export class RegistryController {
  constructor(@Inject(RegistryService) private readonly registryService: RegistryService) {}

  @Get("status")
  async getStatus() {
    const snapshot = await this.registryService.getSnapshot();
    if (!snapshot.registry) {
      return {
        loaded: false,
        signatureValid: false,
        onChainProof: snapshot.onChainProof,
      };
    }

    return {
      loaded: true,
      version: snapshot.registry.version,
      issuedAt: snapshot.registry.issuedAt,
      validUntil: snapshot.registry.validUntil,
      signer: snapshot.registry.signer,
      registryHash: snapshot.registryHash,
      signatureValid: snapshot.signatureValid,
      entryCount: snapshot.registry.entries.length,
      entries: snapshot.registry.entries,
      onChainProof: snapshot.onChainProof,
    };
  }
}
