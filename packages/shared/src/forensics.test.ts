import { describe, expect, it } from "vitest";
import { inspectArtifactBytes, inspectAudioBytes, inspectPdfBytes } from "./forensics.js";

describe("client-side forensics", () => {
  it("inspects PDF metadata, active scripts, and computes sha256", async () => {
    const cleanPdf = new TextEncoder().encode(
      "%PDF-1.7\n1 0 obj\n<< /Producer (Glina Press) /Author (Equipe Glina) /CreationDate (D:20260601100000Z) >>\nendobj\n%%EOF",
    );
    const cleanRes = await inspectPdfBytes(cleanPdf, "boletim.pdf");
    expect(cleanRes.fileType).toBe("pdf");
    expect(cleanRes.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(cleanRes.metadata["Producer"]).toBe("Glina Press");
    expect(cleanRes.hasEmbeddedScriptsOrActions).toBe(false);

    const riskyPdf = new TextEncoder().encode(
      "%PDF-1.7\n<< /Producer (Editor X) /OpenAction << /S /JavaScript /JS (app.alert(1)) >> /URI (https://gl1na.example/bait) >>",
    );
    const riskyRes = await inspectPdfBytes(riskyPdf, "falso.pdf");
    expect(riskyRes.hasEmbeddedScriptsOrActions).toBe(true);
    expect(riskyRes.signals.some((s) => s.id === "pdf_active_actions")).toBe(true);
    expect(riskyRes.signals.some((s) => s.id === "pdf_embedded_links")).toBe(true);
  });

  it("inspects audio containers, synthesis markers, and c2pa presence", async () => {
    const synthMp3 = new TextEncoder().encode(
      "ID3\x03\x00\x00\x00\x00\x00\x20TSSE\x00\x00\x00\x10ElevenLabs-TTS",
    );
    const audioRes = await inspectAudioBytes(synthMp3, "assessor-voz.mp3");
    expect(audioRes.container).toBe("MP3 / ID3");
    expect(audioRes.signals.some((s) => s.id === "audio_synth_metadata_marker")).toBe(true);

    const routed = await inspectArtifactBytes(synthMp3, "assessor-voz.mp3", "audio/mpeg");
    expect(routed.fileType).toBe("audio");
  });
});
