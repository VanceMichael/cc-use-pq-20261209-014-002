import { createHash } from 'node:crypto';

export class RecordError extends Error {
  constructor(readonly code: string, message: string, readonly offset?: number) {
    super(message);
    this.name = 'RecordError';
  }
}

export function sha(data: Uint8Array | string): string {
  return createHash('sha256').update(data).digest('hex');
}

export function object(value: unknown, name: string, fields: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new RecordError('document', name + ' must be an object');
  }
  const row = value as Record<string, unknown>;
  const names = Object.keys(row);
  if (names.length !== fields.length || fields.some(f => !Object.hasOwn(row, f))) {
    throw new RecordError('document', name + ' has unexpected or missing fields');
  }
  return row;
}

export function number(value: unknown, name: string, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) {
    throw new RecordError('range', `${name} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

export function token(value: unknown, name: string): string {
  if (typeof value !== 'string' || !/^[a-z][a-z0-9-]{0,39}$/.test(value)) {
    throw new RecordError('document', name + ' must be a lower-case identifier');
  }
  return value;
}

export function digest(value: unknown, name: string): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) {
    throw new RecordError('document', name + ' must be a SHA-256 digest');
  }
  return value;
}

export function array(value: unknown, name: string, min: number, max: number): unknown[] {
  if (!Array.isArray(value) || value.length < min || value.length > max) {
    throw new RecordError('range', `${name} must contain ${min} to ${max} entries`);
  }
  return value;
}

export function distinct<T>(values: readonly T[], name: string): void {
  if (new Set(values).size !== values.length) throw new RecordError('document', 'duplicate ' + name);
}

export function jsonText(value: unknown): string {
  if (value === null || typeof value === 'string' || typeof value === 'boolean' ||
      (typeof value === 'number' && Number.isFinite(value))) return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(jsonText).join(',') + ']';
  if (value && typeof value === 'object') {
    const pairs = Object.entries(value).sort(([a],[b]) => compare(a,b));
    return '{' + pairs.map(([k,v]) => JSON.stringify(k) + ':' + jsonText(v)).join(',') + '}';
  }
  throw new RecordError('document','value is outside the JSON contract');
}

export function compare(a:string,b:string):number {
  return a === b ? 0 : a < b ? -1 : 1;
}

export const MAX_MINUTE = 0xffffff;
export const MAX_WINDOW = 1440;

export interface Span { start:number; end:number }

export function span(start:unknown,end:unknown,name:string,limit=MAX_WINDOW):Span {
  const first = number(start,name + ' start',0,MAX_MINUTE - 1);
  return {
    start:first,
    end:number(end,name + ' end',first + 1,Math.min(first + limit,MAX_MINUTE)),
  };
}

export function intersection(a: Span, b: Span): Span | undefined {
  const start=Math.max(a.start,b.start);
  const end=Math.min(a.end,b.end);
  return start < end ? {start,end} : undefined;
}

export function intervals(points: Iterable<number>): Span[] {
  const sorted = [...new Set(points)].sort((a,b)=>a-b);
  const result: Span[] = [];
  for (const offset of sorted) {
    const last = result.at(-1);
    if (last && last.end === offset) last.end++;
    else result.push({start:offset,end:offset+1});
  }
  return result;
}
