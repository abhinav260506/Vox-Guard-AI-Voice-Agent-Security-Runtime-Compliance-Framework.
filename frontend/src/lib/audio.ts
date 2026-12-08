// Converts any audio file the browser can decode (WAV, MP3, M4A, OGG, WebM…) into 16 kHz mono 16-bit WAV,
// the format the backend's speech-to-text expects. Done locally, so the original file never leaves the page
// and the upload is as small as possible (32 KB per second of audio).

export const TARGET_SAMPLE_RATE = 16_000;
const BYTES_PER_SECOND = TARGET_SAMPLE_RATE * 2;
const WAV_HEADER_BYTES = 44;

/** Longest clip, in whole seconds, that fits in `maxBytes` once converted. */
export function maxSecondsFor(maxBytes: number): number {
  return Math.floor((maxBytes - WAV_HEADER_BYTES) / BYTES_PER_SECOND);
}

/** Encode mono float samples in [-1, 1] as a 16-bit PCM WAV file. */
export function encodeWav(samples: Float32Array, sampleRate: number): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(WAV_HEADER_BYTES + samples.length * 2);
  const view = new DataView(buffer);
  const ascii = (offset: number, text: string) => {
    for (let i = 0; i < text.length; i += 1) view.setUint8(offset + i, text.charCodeAt(i));
  };
  ascii(0, 'RIFF');
  view.setUint32(4, 36 + samples.length * 2, true);
  ascii(8, 'WAVE');
  ascii(12, 'fmt ');
  view.setUint32(16, 16, true); // PCM chunk size
  view.setUint16(20, 1, true); // PCM format
  view.setUint16(22, 1, true); // mono
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * 2, true); // byte rate
  view.setUint16(32, 2, true); // block align
  view.setUint16(34, 16, true); // bits per sample
  ascii(36, 'data');
  view.setUint32(40, samples.length * 2, true);
  for (let i = 0; i < samples.length; i += 1) {
    const s = Math.max(-1, Math.min(1, samples[i]));
    view.setInt16(WAV_HEADER_BYTES + i * 2, s < 0 ? s * 0x8000 : s * 0x7fff, true);
  }
  return new Uint8Array(buffer);
}

export interface ConvertedAudio { wav: Blob; seconds: number }

/** Decode, mix to mono, resample to 16 kHz and encode as WAV. Throws if the browser cannot decode the file. */
export async function toSpeechWav(file: Blob): Promise<ConvertedAudio> {
  const context = new AudioContext();
  let decoded: AudioBuffer;
  try {
    decoded = await context.decodeAudioData(await file.arrayBuffer());
  } finally {
    void context.close();
  }
  const length = Math.max(1, Math.ceil(decoded.duration * TARGET_SAMPLE_RATE));
  const offline = new OfflineAudioContext(1, length, TARGET_SAMPLE_RATE);
  const source = offline.createBufferSource();
  source.buffer = decoded; // a mono destination downmixes every channel
  source.connect(offline.destination);
  source.start();
  const rendered = await offline.startRendering();
  const wav = encodeWav(rendered.getChannelData(0), TARGET_SAMPLE_RATE);
  return { wav: new Blob([wav], { type: 'audio/wav' }), seconds: decoded.duration };
}
