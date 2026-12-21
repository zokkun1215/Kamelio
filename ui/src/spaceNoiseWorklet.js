// スペースの「強め」ノイズキャンセル用 AudioWorklet プロセッサ。
// 入力はモノラル(呼び出し側でダウンミックス)を想定する。
// - 100Hz 程度の一次ハイパス(低周波のうなり・風切り音を抑える)
// - 9kHz 程度の緩い一次ローパス(高域のヒスノイズを少し抑える)
// - 最初の約 0.35 秒で環境音の下限を推定し、それを基準にしたヒステリシス付き
//   ゲート(無音時は約 -20dB、発話時は素通し)を 4ms/120ms で滑らかに開閉

class KamelioSpaceNoiseGate extends AudioWorkletProcessor {
  constructor() {
    super();
    this.hpPrevX = 0;
    this.hpPrevY = 0;
    this.hpAlpha = Math.exp((-2 * Math.PI * 100) / sampleRate);
    this.lp = 0;
    this.lpAlpha = 1 - Math.exp((-2 * Math.PI * 9000) / sampleRate);
    this.env = 0;
    this.envRelease = Math.exp(-1 / (sampleRate * 0.05));
    this.floor = 0.001;
    this.gate = 1;
    this.hold = 0;
    this.holdSamples = Math.floor(sampleRate * 0.16);
    this.attack = 1 - Math.exp(-1 / (sampleRate * 0.004));
    this.release = 1 - Math.exp(-1 / (sampleRate * 0.12));
    this.warmBlocks = [];
    this.warmSamples = 0;
    this.warmTarget = Math.floor(sampleRate * 0.35);
  }

  process(inputs, outputs) {
    const input = inputs[0];
    const output = outputs[0];
    if (!output || output.length === 0) return true;
    if (!input || input.length === 0) {
      for (let ch = 0; ch < output.length; ch++) output[ch].fill(0);
      return true;
    }
    const inp = input[0];
    const out = output[0];
    const n = Math.min(inp.length, out.length);

    if (this.warmSamples < this.warmTarget) {
      let sumSq = 0;
      for (let i = 0; i < n; i++) {
        const x = inp[i] || 0;
        const hp = this.hpAlpha * (this.hpPrevY + x - this.hpPrevX);
        this.hpPrevX = x;
        this.hpPrevY = hp;
        this.lp += this.lpAlpha * (hp - this.lp);
        const y = this.lp;
        const a = Math.abs(y);
        this.env = a > this.env ? a : this.env * this.envRelease;
        sumSq += a * a;
        out[i] = y;
      }
      for (let ch = 1; ch < output.length; ch++) output[ch].fill(0, 0, n);
      this.warmBlocks.push(Math.sqrt(sumSq / Math.max(1, n)));
      this.warmSamples += n;
      if (this.warmSamples >= this.warmTarget) {
        const sorted = this.warmBlocks.slice().sort((a, b) => a - b);
        const q = sorted[Math.floor(sorted.length * 0.25)] || 0.001;
        this.floor = Math.max(0.0004, Math.min(0.02, q * 0.9));
        this.warmBlocks = [];
      }
      return true;
    }

    for (let i = 0; i < n; i++) {
      const x = inp[i] || 0;
      const hp = this.hpAlpha * (this.hpPrevY + x - this.hpPrevX);
      this.hpPrevX = x;
      this.hpPrevY = hp;
      this.lp += this.lpAlpha * (hp - this.lp);
      const y = this.lp;
      const a = Math.abs(y);
      this.env = a > this.env ? a : this.env * this.envRelease;
      if (this.env < this.floor * 2.2) {
        this.floor += (this.env - this.floor) * 0.00004;
      } else {
        this.floor += (this.env - this.floor) * 0.0000004;
      }
      if (this.floor < 0.0004) this.floor = 0.0004;
      else if (this.floor > 0.02) this.floor = 0.02;
      const openTh = Math.max(0.003, this.floor * 2.4);
      const closeTh = Math.max(0.0015, this.floor * 1.35);
      if (this.env > openTh) this.hold = this.holdSamples;
      else if (this.hold > 0) this.hold--;
      const open = this.env > openTh || (this.hold > 0 && this.env > closeTh);
      const target = open ? 1 : 0.1;
      const coef = target > this.gate ? this.attack : this.release;
      this.gate += (target - this.gate) * coef;
      out[i] = y * this.gate;
    }
    for (let ch = 1; ch < output.length; ch++) output[ch].fill(0, 0, n);
    return true;
  }
}

registerProcessor("kamelio-space-noise-gate", KamelioSpaceNoiseGate);
