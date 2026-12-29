import type { KeyId } from "./key-id.js";
import type { KeyPurpose } from "./types.js";
import { MajikKeyError } from "../error.js";

const MAGIC = new Uint8Array([0x4d, 0x4a, 0x4b, 0x43]); // MJKC
const VERSION = 1;
const PUBLIC_KIND = 1;
const PRIVATE_KIND = 2;
const MAX_COMPONENTS = 16;
const MAX_COMPONENT_BYTES = 64 * 1024;
const MAX_BUNDLE_BYTES = 2 * 1024 * 1024;

/**
 * One independent keypair included in a generic Majik composite bundle.
 * This is a container entry, not a standardized composite cryptographic key.
 */
export interface CompositeKeyComponentInput {
  /** Permanent Majik Key namespace identifier. */
  readonly id: KeyId;
  /** Public-key bytes for this component. */
  readonly publicKey: Uint8Array;
  /** Plaintext private-key bytes. Sensitive and copied by the constructor. */
  readonly privateKey: Uint8Array;
}

/**
 * Detached component material returned by MajikCompositeKeypair.getComponent().
 * privateKey contains plaintext secret material and must be disposed by the caller.
 */
export interface CompositeKeyComponent {
  readonly id: KeyId;
  readonly publicKey: Uint8Array;
  readonly privateKey: Uint8Array;
}

/**
 * Ordered, versioned container of independent Majik Key keypairs.
 *
 * It does not combine the component algorithms mathematically, does not define
 * a signature or key-agreement scheme, and must not be represented as an
 * RFC 10073 composite algorithm unless a separate standards profile explicitly
 * defines that encoding and operation.
 */
export interface CompositeKeypair {
  /** Generated descriptive identifier, e.g. cmp:pq-ml-dsa-44+pq-slh-dsa-sha2-128s. */
  readonly id: string;
  /** Component KeyIds in first-occurrence input order. */
  readonly algorithms: readonly KeyId[];
  /** Registered purposes represented by the component keys, in first-occurrence order. */
  readonly purposes: readonly Exclude<KeyPurpose, "wallet">[];
  /** Single purpose, or "mixed" when multiple non-wallet purposes are bundled. */
  readonly purpose: Exclude<KeyPurpose, "wallet"> | "mixed";
  /** MJKC version 1 public bundle encoding. */
  readonly public: Uint8Array;
  /** MJKC version 1 private bundle encoding. Contains plaintext secrets. */
  readonly private: Uint8Array;
  /** Return detached copies of each component's public/private material. */
  getComponent(id: KeyId): CompositeKeyComponent;
  /** Wipe component private buffers owned by this bundle. */
  destroy(): void;
  /** Alias for destroy(). */
  dispose(): void;
}

interface StoredComponent {
  readonly id: KeyId;
  readonly publicKey: Uint8Array;
  readonly privateKey: Uint8Array;
}

function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

function writeU16(target: Uint8Array, offset: number, value: number): number {
  target[offset] = (value >>> 8) & 0xff;
  target[offset + 1] = value & 0xff;
  return offset + 2;
}

function writeU32(target: Uint8Array, offset: number, value: number): number {
  target[offset] = (value >>> 24) & 0xff;
  target[offset + 1] = (value >>> 16) & 0xff;
  target[offset + 2] = (value >>> 8) & 0xff;
  target[offset + 3] = value & 0xff;
  return offset + 4;
}

function encodedLength(components: readonly StoredComponent[], kind: number): number {
  let total = MAGIC.length + 1 + 1 + 2;
  for (const component of components) {
    const idBytes = utf8(component.id);
    const bytes = kind === PUBLIC_KIND ? component.publicKey : component.privateKey;
    total += 2 + idBytes.length + 4 + bytes.length;
    idBytes.fill(0);
  }
  return total;
}

function encodeBundle(components: readonly StoredComponent[], kind: number): Uint8Array {
  if (components.length < 2 || components.length > MAX_COMPONENTS) {
    throw new MajikKeyError("Composite bundle component count is outside the supported range");
  }
  const total = encodedLength(components, kind);
  if (total > MAX_BUNDLE_BYTES) {
    throw new MajikKeyError("Composite bundle exceeds the 2 MiB encoding limit");
  }

  const output = new Uint8Array(total);
  output.set(MAGIC, 0);
  let offset = MAGIC.length;
  output[offset++] = VERSION;
  output[offset++] = kind;
  offset = writeU16(output, offset, components.length);

  for (const component of components) {
    const idBytes = utf8(component.id);
    const keyBytes = kind === PUBLIC_KIND ? component.publicKey : component.privateKey;
    offset = writeU16(output, offset, idBytes.length);
    output.set(idBytes, offset);
    offset += idBytes.length;
    offset = writeU32(output, offset, keyBytes.length);
    output.set(keyBytes, offset);
    offset += keyBytes.length;
    idBytes.fill(0);
  }
  return output;
}

/**
 * A disposable view over an ordered collection of independently derived
 * keypairs. The bundle never changes or owns the source account's key slots.
 */
export class MajikCompositeKeypair implements CompositeKeypair {
  readonly id: string;
  readonly algorithms: readonly KeyId[];
  readonly purposes: readonly Exclude<KeyPurpose, "wallet">[];
  readonly purpose: Exclude<KeyPurpose, "wallet"> | "mixed";
  #components: StoredComponent[];
  #destroyed = false;

  /**
   * @param components Unique, already validated keypair components in intended order.
   * @param purposes Registered non-wallet purposes represented by the components.
   * @internal Prefer MajikKey.composeKeypair() so account presence and unlock state are checked.
   */
  constructor(
    components: readonly CompositeKeyComponentInput[],
    purposes: readonly Exclude<KeyPurpose, "wallet">[],
  ) {
    if (components.length < 2 || components.length > MAX_COMPONENTS) {
      throw new MajikKeyError(
        "A composite bundle requires between 2 and 16 distinct components",
      );
    }

    const seen = new Set<string>();
    const copied: StoredComponent[] = [];
    try {
      for (const component of components) {
        if (seen.has(component.id)) {
          throw new MajikKeyError("Composite bundle components must be unique");
        }
        seen.add(component.id);
        if (
          !(component.publicKey instanceof Uint8Array) ||
          !(component.privateKey instanceof Uint8Array) ||
          component.publicKey.length === 0 ||
          component.privateKey.length === 0 ||
          component.publicKey.length > MAX_COMPONENT_BYTES ||
          component.privateKey.length > MAX_COMPONENT_BYTES
        ) {
          throw new MajikKeyError("Composite bundle contains invalid or oversized key material");
        }
        copied.push({
          id: component.id,
          publicKey: new Uint8Array(component.publicKey),
          privateKey: new Uint8Array(component.privateKey),
        });
      }
    } catch (error) {
      for (const component of copied) component.privateKey.fill(0);
      if (error instanceof MajikKeyError) throw error;
      throw new MajikKeyError("Unable to construct composite key bundle", error);
    }

    const validPurposes = new Set<KeyPurpose>(["signature", "key-agreement", "kem"]);
    if (
      !Array.isArray(purposes) ||
      purposes.length === 0 ||
      purposes.some((purpose) => !validPurposes.has(purpose))
    ) {
      for (const component of copied) component.privateKey.fill(0);
      throw new MajikKeyError("Composite bundle purposes must be non-wallet cryptographic purposes");
    }
    const normalizedPurposes = [...new Set(purposes)];
    if (normalizedPurposes.length === 0) {
      for (const component of copied) component.privateKey.fill(0);
      throw new MajikKeyError("Composite bundle requires at least one non-wallet purpose");
    }

    this.#components = copied;
    this.algorithms = Object.freeze(copied.map((component) => component.id));
    this.id = "cmp:" + this.algorithms.map((id) => id.replace(":", "-")).join("+");
    this.purposes = Object.freeze(normalizedPurposes);
    this.purpose = normalizedPurposes.length === 1 ? normalizedPurposes[0]! : "mixed";
    Object.freeze(this);
  }

  /** MJKC v1 encoded public components, in the original composition order. */
  get public(): Uint8Array {
    this.#assertActive();
    return encodeBundle(this.#components, PUBLIC_KIND);
  }

  /**
   * MJKC v1 encoded private components, in the original composition order.
   * WARNING: This is plaintext secret material. Wipe the returned buffer after use.
   */
  get private(): Uint8Array {
    this.#assertActive();
    return encodeBundle(this.#components, PRIVATE_KIND);
  }

  /** Return detached public/private key bytes for one component. */
  getComponent(id: KeyId): CompositeKeyComponent {
    this.#assertActive();
    const component = this.#components.find((entry) => entry.id === id);
    if (!component) throw new MajikKeyError("The requested key is not part of this composite bundle");
    return {
      id: component.id,
      publicKey: new Uint8Array(component.publicKey),
      privateKey: new Uint8Array(component.privateKey),
    };
  }

  /** Wipe private material held by this bundle and make future access fail. */
  destroy(): void {
    if (this.#destroyed) return;
    for (const component of this.#components) component.privateKey.fill(0);
    this.#components = [];
    this.#destroyed = true;
  }

  /** Alias for destroy(). */
  dispose(): void {
    this.destroy();
  }

  #assertActive(): void {
    if (this.#destroyed) {
      throw new MajikKeyError("Composite key bundle has been destroyed");
    }
  }
}
