import { BaronError } from './errors';

/** Throw a Cancelled error when a prompt returns undefined (user pressed Escape). */
export function required<T>(v: T | undefined): T {
  if (v === undefined) {
    throw new BaronError('Cancelled', 'Cancelled by user.');
  }
  return v;
}
