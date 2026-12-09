import { RecordError } from '../input.js';

export class BitReader {
  private cursor = 0;

  constructor(private bytes: Buffer, readonly absoluteStart: number) {}

  private fail(code: string, message: string): never {
    throw new RecordError(code,message,this.absoluteStart+Math.floor(this.cursor/8));
  }

  bits(width: number): number {
    if (width < 1 || width > 24 || this.cursor + width > this.bytes.length * 8) {
      this.fail('bit-truncation','sample bit field ends outside its frame');
    }
    let value = 0;
    let into = 0;
    while (width > 0) {
      const shift = this.cursor & 7;
      const count = Math.min(width,8-shift);
      const mask = (1<<count)-1;
      value |= ((this.bytes[this.cursor >>> 3]! >>> shift) & mask) << into;
      this.cursor += count;
      into += count;
      width -= count;
    }
    return value;
  }

  signed(width: number): number {
    const n = this.bits(width);
    const sign = 1 << (width-1);
    return (n ^ sign) - sign;
  }

  end(): void {
    const remaining = this.bytes.length*8 - this.cursor;
    if (remaining >= 8) this.fail('bit-tail','frame has unconsumed whole bytes');
    if (remaining && this.bits(remaining)!==0) this.fail('bit-padding','nonzero unused bits in final byte');
  }
}

export class BitWriter {
  private cursor = 0;
  private bytes: Buffer;

  constructor(maxBytes: number) {
    this.bytes = Buffer.alloc(maxBytes);
  }

  bits(width: number, value: number): void {
    if (!Number.isInteger(value) || value < 0 || value >= 2**width || width < 1 || width > 24 ||
        width + this.cursor > this.bytes.length*8) {
      throw new RecordError('bit-encode','sample bit value or frame boundary is invalid');
    }
    while (width > 0) {
      const index = this.cursor >>> 3;
      const shift = this.cursor & 7;
      const count = Math.min(width,8-shift);
      const mask = (1<<count)-1;
      this.bytes[index] = this.bytes[index]! | ((value & mask) << shift);
      this.cursor += count;
      width -= count;
      value >>>= count;
    }
  }

  signed(width: number, value: number): void {
    if (!Number.isInteger(value) || value < -(2**(width-1)) || value >= 2**(width-1)) {
      throw new RecordError('bit-encode','signed sample is outside its representation');
    }
    this.bits(width, value & ((1<<width)-1));
  }

  finish(): Buffer {
    return this.bytes.subarray(0,Math.ceil(this.cursor/8));
  }
}
