#!/usr/bin/env python3
import argparse
import math
import sys
from pathlib import Path
from PIL import Image

MAGIC = b"STEG"
HEADER_SIZE = 8  # 4 bytes magic + 4 bytes payload length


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


def image_capacity_bytes(img: Image.Image) -> int:
    width, height = img.size
    usable_bits = width * height * 3  # RGB LSBs only
    return (usable_bits // 8) - HEADER_SIZE


def iter_rgb_channel_positions(img: Image.Image):
    width, height = img.size
    for y in range(height):
        for x in range(width):
            yield x, y, 0
            yield x, y, 1
            yield x, y, 2


def set_lsb(value: int, bit: int) -> int:
    return (value & 0xFE) | (bit & 1)


def get_lsb(value: int) -> int:
    return value & 1


def encode_text_into_image(infile: Path, outfile: Path, message: str):
    img = Image.open(infile).convert("RGBA")
    payload = message.encode("utf-8")
    header = MAGIC + len(payload).to_bytes(4, "big")
    blob = header + payload

    cap = image_capacity_bytes(img)
    if len(payload) > cap:
        raise ValueError(
            f"Message too large. Payload bytes: {len(payload)}, capacity: {cap}"
        )

    pixels = img.load()
    bitstream = bytes_to_bits(blob)

    try:
        for x, y, c in iter_rgb_channel_positions(img):
            bit = next(bitstream)
            px = list(pixels[x, y])
            px[c] = set_lsb(px[c], bit)
            pixels[x, y] = tuple(px)
    except StopIteration:
        pass

    img.save(outfile)
    print(f"[+] Wrote stego image: {outfile}")
    print(f"[+] Hidden payload bytes: {len(payload)}")


def extract_bits(img: Image.Image, num_bits: int):
    pixels = img.load()
    bits = []
    for x, y, c in iter_rgb_channel_positions(img):
        px = pixels[x, y]
        bits.append(get_lsb(px[c]))
        if len(bits) >= num_bits:
            return bits
    return bits


def decode_text_from_image(infile: Path) -> str:
    img = Image.open(infile).convert("RGBA")

    header_bits = extract_bits(img, HEADER_SIZE * 8)
    header = bits_to_bytes(header_bits)

    if len(header) < HEADER_SIZE:
        raise ValueError("Image does not contain enough data for a header.")

    magic = header[:4]
    if magic != MAGIC:
        raise ValueError("Magic header not found. This does not look like one of our stego images.")

    length = int.from_bytes(header[4:8], "big")
    total_bits = (HEADER_SIZE + length) * 8
    full_bits = extract_bits(img, total_bits)
    full_data = bits_to_bytes(full_bits)

    payload = full_data[HEADER_SIZE:HEADER_SIZE + length]
    return payload.decode("utf-8", errors="replace")


def main():
    parser = argparse.ArgumentParser(description="Simple PNG LSB steganography tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_cap = sub.add_parser("capacity", help="Show text payload capacity of an image")
    p_cap.add_argument("image", type=Path)

    p_enc = sub.add_parser("encode", help="Hide text inside a PNG/BMP image")
    p_enc.add_argument("input_image", type=Path)
    p_enc.add_argument("output_image", type=Path)
    group = p_enc.add_mutually_exclusive_group(required=True)
    group.add_argument("-m", "--message", type=str, help="Message to hide")
    group.add_argument("-f", "--message-file", type=Path, help="Path to a UTF-8 text file to hide")

    p_dec = sub.add_parser("decode", help="Extract hidden text from an image")
    p_dec.add_argument("image", type=Path)
    p_dec.add_argument("-o", "--output-file", type=Path, help="Write extracted text to a file")

    args = parser.parse_args()

    if args.cmd == "capacity":
        img = Image.open(args.image).convert("RGBA")
        cap = image_capacity_bytes(img)
        print(f"Image: {args.image}")
        print(f"Size: {img.size[0]}x{img.size[1]}")
        print(f"Approx text payload capacity: {cap} bytes")

    elif args.cmd == "encode":
        if args.message is not None:
            message = args.message
        else:
            message = args.message_file.read_text(encoding="utf-8")
        encode_text_into_image(args.input_image, args.output_image, message)

    elif args.cmd == "decode":
        message = decode_text_from_image(args.image)
        if args.output_file:
            args.output_file.write_text(message, encoding="utf-8")
            print(f"[+] Extracted text written to: {args.output_file}")
        else:
            print(message)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"[!] Error: {e}", file=sys.stderr)
        sys.exit(1)
