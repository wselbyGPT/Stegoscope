#!/usr/bin/env python3
import argparse
import hashlib
import os
import struct
import sys
from pathlib import Path

from PIL import Image

MAGIC = b"STG2"
VERSION = 1

# Header:
# 4s   magic
# B    version
# B    flags
# H    filename length
# Q    payload length
# 32s  sha256(payload)
#
# Total fixed header size = 48 bytes
HEADER_FMT = ">4sBBHQ32s"
HEADER_SIZE = struct.calcsize(HEADER_FMT)


def bytes_to_bits(data: bytes):
    for byte in data:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1


def bits_to_bytes(bits):
    out = bytearray()
    cur = 0
    count = 0
    for bit in bits:
        cur = (cur << 1) | bit
        count += 1
        if count == 8:
            out.append(cur)
            cur = 0
            count = 0
    return bytes(out)


def set_lsb(value: int, bit: int) -> int:
    return (value & 0xFE) | (bit & 1)


def get_lsb(value: int) -> int:
    return value & 1


def iter_rgb_positions(img: Image.Image):
    width, height = img.size
    for y in range(height):
        for x in range(width):
            yield x, y, 0
            yield x, y, 1
            yield x, y, 2


def total_capacity_bytes(img: Image.Image) -> int:
    width, height = img.size
    usable_bits = width * height * 3
    return usable_bits // 8


def payload_capacity_bytes(img: Image.Image) -> int:
    # Raw total minus minimum fixed header. Actual usable capacity is slightly lower
    # once filename bytes are included.
    return max(0, total_capacity_bytes(img) - HEADER_SIZE)


def read_bits(img: Image.Image, num_bits: int):
    pixels = img.load()
    bits = []
    for x, y, c in iter_rgb_positions(img):
        px = pixels[x, y]
        bits.append(get_lsb(px[c]))
        if len(bits) >= num_bits:
            return bits
    return bits


def read_bytes(img: Image.Image, num_bytes: int) -> bytes:
    bits = read_bits(img, num_bytes * 8)
    return bits_to_bytes(bits)


def safe_filename(name: str) -> str:
    name = os.path.basename(name)
    if not name:
        name = "extracted.bin"
    return name


def encode_file_into_image(input_image: Path, output_image: Path, secret_file: Path, stored_name: str | None):
    if not input_image.exists():
        raise FileNotFoundError(f"Input image not found: {input_image}")
    if not secret_file.exists():
        raise FileNotFoundError(f"Secret file not found: {secret_file}")

    img = Image.open(input_image).convert("RGBA")
    payload = secret_file.read_bytes()

    filename = stored_name if stored_name else secret_file.name
    filename_bytes = filename.encode("utf-8")
    if len(filename_bytes) > 65535:
        raise ValueError("Stored filename is too long.")

    digest = hashlib.sha256(payload).digest()
    header = struct.pack(
        HEADER_FMT,
        MAGIC,
        VERSION,
        0,  # flags
        len(filename_bytes),
        len(payload),
        digest,
    )

    blob = header + filename_bytes + payload
    cap = total_capacity_bytes(img)

    if len(blob) > cap:
        raise ValueError(
            f"Not enough capacity.\n"
            f"Need: {len(blob)} bytes\n"
            f"Have: {cap} bytes\n"
            f"Try a larger PNG/BMP image."
        )

    pixels = img.load()
    bitstream = bytes_to_bits(blob)

    try:
        for x, y, c in iter_rgb_positions(img):
            bit = next(bitstream)
            px = list(pixels[x, y])
            px[c] = set_lsb(px[c], bit)
            pixels[x, y] = tuple(px)
    except StopIteration:
        pass

    img.save(output_image)

    print(f"[+] Wrote stego image: {output_image}")
    print(f"[+] Embedded file: {secret_file}")
    print(f"[+] Stored name: {filename}")
    print(f"[+] Payload bytes: {len(payload)}")
    print(f"[+] Total embedded bytes (header+name+payload): {len(blob)}")
    print(f"[+] SHA-256: {digest.hex()}")


def parse_embedded_metadata(img: Image.Image):
    fixed = read_bytes(img, HEADER_SIZE)
    if len(fixed) < HEADER_SIZE:
        raise ValueError("Image does not contain enough data for a valid header.")

    magic, version, flags, name_len, payload_len, digest = struct.unpack(HEADER_FMT, fixed)

    if magic != MAGIC:
        raise ValueError("Magic header not found. This image does not look like one of our stego files.")

    if version != VERSION:
        raise ValueError(f"Unsupported version: {version}")

    total_bytes_needed = HEADER_SIZE + name_len + payload_len
    raw = read_bytes(img, total_bytes_needed)
    if len(raw) < total_bytes_needed:
        raise ValueError("Embedded data appears truncated.")

    filename_bytes = raw[HEADER_SIZE:HEADER_SIZE + name_len]
    payload = raw[HEADER_SIZE + name_len:HEADER_SIZE + name_len + payload_len]

    try:
        filename = filename_bytes.decode("utf-8")
    except UnicodeDecodeError:
        filename = "extracted.bin"

    filename = safe_filename(filename)

    actual_digest = hashlib.sha256(payload).digest()
    return {
        "version": version,
        "flags": flags,
        "filename": filename,
        "filename_len": name_len,
        "payload_len": payload_len,
        "sha256_expected": digest.hex(),
        "sha256_actual": actual_digest.hex(),
        "sha256_ok": actual_digest == digest,
        "payload": payload,
        "total_embedded_bytes": total_bytes_needed,
    }


def decode_file_from_image(stego_image: Path, output_dir: Path | None, output_name: str | None):
    if not stego_image.exists():
        raise FileNotFoundError(f"Stego image not found: {stego_image}")

    img = Image.open(stego_image).convert("RGBA")
    meta = parse_embedded_metadata(img)

    out_dir = output_dir if output_dir else Path(".")
    out_dir.mkdir(parents=True, exist_ok=True)

    filename = safe_filename(output_name) if output_name else meta["filename"]
    out_path = out_dir / filename
    out_path.write_bytes(meta["payload"])

    print(f"[+] Extracted file: {out_path}")
    print(f"[+] Payload bytes: {meta['payload_len']}")
    print(f"[+] SHA-256 expected: {meta['sha256_expected']}")
    print(f"[+] SHA-256 actual:   {meta['sha256_actual']}")
    print(f"[+] Integrity check:  {'OK' if meta['sha256_ok'] else 'FAILED'}")

    if not meta["sha256_ok"]:
        raise ValueError("Integrity check failed. The image may have been modified or corrupted.")


def show_capacity(image_path: Path):
    if not image_path.exists():
        raise FileNotFoundError(f"Image not found: {image_path}")

    img = Image.open(image_path).convert("RGBA")
    total = total_capacity_bytes(img)
    payload_est = payload_capacity_bytes(img)

    print(f"Image: {image_path}")
    print(f"Size: {img.size[0]}x{img.size[1]}")
    print(f"Total raw capacity: {total} bytes")
    print(f"Approx payload capacity: {payload_est} bytes")
    print("Note: actual usable capacity is slightly lower once filename bytes are included.")


def show_info(image_path: Path):
    if not image_path.exists():
        raise FileNotFoundError(f"Image not found: {image_path}")

    img = Image.open(image_path).convert("RGBA")
    total = total_capacity_bytes(img)

    print(f"Image: {image_path}")
    print(f"Size: {img.size[0]}x{img.size[1]}")
    print(f"Total raw capacity: {total} bytes")

    try:
        meta = parse_embedded_metadata(img)
    except Exception as e:
        print(f"[!] No valid embedded payload found: {e}")
        return

    print("[+] Embedded payload detected")
    print(f"    Version: {meta['version']}")
    print(f"    Stored filename: {meta['filename']}")
    print(f"    Filename bytes: {meta['filename_len']}")
    print(f"    Payload bytes: {meta['payload_len']}")
    print(f"    Total embedded bytes: {meta['total_embedded_bytes']}")
    print(f"    SHA-256 expected: {meta['sha256_expected']}")
    print(f"    SHA-256 actual:   {meta['sha256_actual']}")
    print(f"    Integrity check:  {'OK' if meta['sha256_ok'] else 'FAILED'}")


def main():
    parser = argparse.ArgumentParser(description="Hide any file inside a PNG/BMP using simple RGB LSB steganography.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_capacity = sub.add_parser("capacity", help="Show image capacity")
    p_capacity.add_argument("image", type=Path)

    p_encode = sub.add_parser("encode", help="Embed a file into an image")
    p_encode.add_argument("input_image", type=Path)
    p_encode.add_argument("output_image", type=Path)
    p_encode.add_argument("secret_file", type=Path)
    p_encode.add_argument("--name", type=str, help="Override stored filename inside the image")

    p_decode = sub.add_parser("decode", help="Extract a file from a stego image")
    p_decode.add_argument("image", type=Path)
    p_decode.add_argument("-d", "--output-dir", type=Path, help="Directory to write extracted file into")
    p_decode.add_argument("-o", "--output-name", type=str, help="Override extracted filename")

    p_info = sub.add_parser("info", help="Inspect embedded payload metadata")
    p_info.add_argument("image", type=Path)

    args = parser.parse_args()

    if args.cmd == "capacity":
        show_capacity(args.image)
    elif args.cmd == "encode":
        encode_file_into_image(args.input_image, args.output_image, args.secret_file, args.name)
    elif args.cmd == "decode":
        decode_file_from_image(args.image, args.output_dir, args.output_name)
    elif args.cmd == "info":
        show_info(args.image)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"[!] Error: {e}", file=sys.stderr)
        sys.exit(1)
