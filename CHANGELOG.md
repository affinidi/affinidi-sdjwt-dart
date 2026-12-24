# Change Log

All notable changes to this project will be documented in this file.
See [Conventional Commits](https://conventionalcommits.org) for commit guidelines.

## 2026-12-24

### Changes

---

Packages with breaking changes:

 - [`selective_disclosure_jwt` - `v2.0.0`](#selective_disclosure_jwt---v200)

Packages with other changes:

 - There are no other changes in this release.

---

#### `selective_disclosure_jwt` - `v2.0.0`

 - **FIX**(verify): reject SD-JWTs whose signature does not verify (#13).
 - **BREAKING** **FEAT**: let sign() set the typ header, e.g. dc+sd-jwt for SD-JWT VC (#18).

## 2.0.0

> Note: This release has breaking changes.

 - **FIX**(verify): reject SD-JWTs whose signature does not verify (#13).
 - **BREAKING** **FEAT**: let sign() set the typ header, e.g. dc+sd-jwt for SD-JWT VC (#18).


## 2026-12-15

### Changes

---

Packages with breaking changes:

 - There are no breaking changes in this release.

Packages with other changes:

 - [`selective_disclosure_jwt` - `v1.1.2`](#selective_disclosure_jwt---v112)

---

#### `selective_disclosure_jwt` - `v1.1.2`

 - **FIX**(verify): reject SD-JWTs whose signature does not verify (#13).

## 1.1.2

 - **FIX**(verify): reject SD-JWTs whose signature does not verify (#13).


## 2025-10-13

### Changes

---

Packages with breaking changes:

 - There are no breaking changes in this release.

Packages with other changes:

 - [`selective_disclosure_jwt` - `v1.1.1`](#selective_disclosure_jwt---v111)

---

#### `selective_disclosure_jwt` - `v1.1.1`

 - **FIX**: add type safety for JWT payload handling (#12).

## 1.1.1

 - **FIX**: add type safety for JWT payload handling (#12).


## 2025-05-23

### Changes

---

Packages with breaking changes:

 - There are no breaking changes in this release.

Packages with other changes:

 - [`selective_disclosure_jwt` - `v1.1.0`](#selective_disclosure_jwt---v110)

---

#### `selective_disclosure_jwt` - `v1.1.0`

 - **FEAT**: Ed25519 algorithm support added (#11).

## 1.1.0

 - **FEAT**: Ed25519 algorithm support added (#11).


## 2025-05-12

### Changes

---

Packages with breaking changes:

 - There are no breaking changes in this release.

Packages with other changes:

 - [`selective_disclosure_jwt` - `v1.0.3`](#selective_disclosure_jwt---v103)

---

#### `selective_disclosure_jwt` - `v1.0.3`

 - **FIX**: jose_plus and crypto_keys_plus upgraded (#10).

## 1.0.3

 - **FIX**: jose_plus and crypto_keys_plus upgraded (#10).


## 2025-05-06

### Changes

---

Packages with breaking changes:

 - There are no breaking changes in this release.

Packages with other changes:

 - [`selective_disclosure_jwt` - `v1.0.1`](#selective_disclosure_jwt---v101)

---

#### `selective_disclosure_jwt` - `v1.0.1`

 - **FIX**: downgrade meta to 1.15.0 to increase compatibility with older flutter versions (#9).

## 1.0.1

 - **FIX**: downgrade meta to 1.15.0 to increase compatibility with older flutter versions (#9).


## 2025-04-16

### Changes

---

Packages with breaking changes:

 - There are no breaking changes in this release.

Packages with other changes:

 - [`selective_disclosure_jwt` - `v1.0.0`](#selective_disclosure_jwt---v110)

---

#### `selective_disclosure_jwt` - `v1.0.0`

 - **FIX**: updates on installation, info alignments (#6).
 - **FIX**: updated the package version to a pre-release (#2).
 - **FEAT**: Initial release.
 - **FEAT**: Make signer async (#5).
 - **FEAT**: prepare for publication (#1).

## 1.0.0

 - **FIX**: updates on installation, info alignments (#6).
 - **FIX**: updated the package version to a pre-release (#2).
 - **FEAT**: Initial release.
 - **FEAT**: Make signer async (#5).
 - **FEAT**: prepare for publication (#1).