"""cli_lf — Low Frequency commands (lf ...).

EM410x/EM4x05, HID Prox, ioProx, PAC, Viking, IDTECK, Jablotron, FDX-B,
Indala, T55xx, and generic LF. Includes the LF *ArgsUnit base classes moved
out of cli_core. Split out of chameleon_cli_unit; foundation imported
explicitly from cli_core."""

import os
import re
import struct
import argparse
import sys
import collections

import lf_info
from fdxb_country import country_code_name
from cli_core import (
    jablotron_card_id,
    paradox_crc_status,
    paradox_encode_fields,
    paradox_fields,
    paradox_wire_payload,
    pac_encode_raw,
    indala_encode_raw,
    indala_format_output,
    lf_indala,
    ArgsParserError,
    ArgumentParserNoExit,
    BaseCLIUnit,
    C0,
    CC,
    CG,
    CR,
    CY,
    DeviceRequiredUnit,
    HIDFormat,
    IDTECK_PREAMBLE_HEX,
    ReaderRequiredUnit,
    SlotIndexArgsAndGoUnit,
    SlotNumber,
    Status,
    TagSpecificType,
    UnexpectedResponseError,
    Union,
    _box,
    _fdxb_build_frame,
    _fdxb_crc16,
    _fdxb_crc_ok,
    _fdxb_frame_ok,
    _idteck_frame_info,
    color_string,
    data,
    describe_country_code,
    indala_decode_raw,
    hw,
    lf,
    lf_em_410x,
    lf_em_4x05,
    lf_fdxb,
    lf_generic,
    lf_hid_prox,
    lf_idteck,
    lf_ioprox,
    lf_jablotron,
    lf_pyramid,
    lf_paradox,
    lf_pac,
    lf_t55xx,
    lf_viking,
)

# --- LF argument-unit base classes (moved from cli_core) ---


class LFEMIdArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "--id", type=str, required=required, help="EM410x tag id", metavar="<hex>"
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        if args.id is None or not re.match(
            r"^([a-fA-F0-9]{10}|[a-fA-F0-9]{26})$", args.id
        ):
            raise ArgsParserError("ID must include 10 or 26 HEX symbols")
        return True

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError("Please implement this")

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


class LFHIDIdArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        formats = [x.name for x in HIDFormat]
        parser.add_argument(
            "-f",
            "--format",
            type=str,
            required=required,
            help="HIDProx card format",
            metavar="",
            choices=formats,
        )
        parser.add_argument(
            "--fc",
            type=int,
            required=False,
            help="HIDProx tag facility code",
            metavar="<int>",
        )
        parser.add_argument(
            "--cn",
            type=int,
            required=required,
            help="HIDProx tag card number",
            metavar="<int>",
        )
        parser.add_argument(
            "--il",
            type=int,
            required=False,
            help="HIDProx tag issue level",
            metavar="<int>",
        )
        parser.add_argument(
            "--oem", type=int, required=False, help="HIDProx tag OEM", metavar="<int>"
        )
        return parser

    @staticmethod
    def check_limits(
        format: int,
        fc: Union[int, None],
        cn: Union[int, None],
        il: Union[int, None],
        oem: Union[int, None],
    ):
        limits = {
            HIDFormat.H10301: [0xFF, 0xFFFF, 0, 0],
            HIDFormat.IND26: [0xFFF, 0xFFF, 0, 0],
            HIDFormat.IND27: [0x1FFF, 0x3FFF, 0, 0],
            HIDFormat.INDASC27: [0x1FFF, 0x3FFF, 0, 0],
            HIDFormat.TECOM27: [0x7FF, 0xFFFF, 0, 0],
            HIDFormat.W2804: [0xFF, 0x7FFF, 0, 0],
            HIDFormat.IND29: [0x1FFF, 0xFFFF, 0, 0],
            HIDFormat.ATSW30: [0xFFF, 0xFFFF, 0, 0],
            HIDFormat.ADT31: [0xF, 0x7FFFFF, 0, 0],
            HIDFormat.HCP32: [0, 0x3FFF, 0, 0],
            HIDFormat.HPP32: [0xFFF, 0x7FFFF, 0, 0],
            HIDFormat.KASTLE: [0xFF, 0xFFFF, 0x1F, 0],
            HIDFormat.KANTECH: [0xFF, 0xFFFF, 0, 0],
            HIDFormat.WIE32: [0xFFF, 0xFFFF, 0, 0],
            HIDFormat.D10202: [0x7F, 0xFFFFFF, 0, 0],
            HIDFormat.H10306: [0xFFFF, 0xFFFF, 0, 0],
            HIDFormat.N10002: [0xFFFF, 0xFFFF, 0, 0],
            HIDFormat.OPTUS34: [0x3FF, 0xFFFF, 0, 0],
            HIDFormat.SMP34: [0x3FF, 0xFFFF, 0x7, 0],
            HIDFormat.BQT34: [0xFF, 0xFFFFFF, 0, 0],
            HIDFormat.C1K35S: [0xFFF, 0xFFFFF, 0, 0],
            HIDFormat.C15001: [0xFF, 0xFFFF, 0, 0x3FF],
            HIDFormat.S12906: [0xFF, 0xFFFFFF, 0x3, 0],
            HIDFormat.ACTPHID: [0xFF, 0xFFFFFF, 0, 0x3FF],
            HIDFormat.SIE36: [0x3FFFF, 0xFFFF, 0, 0],
            HIDFormat.H10320: [0, 99999999, 0, 0],
            HIDFormat.H10302: [0, 0x7FFFFFFFF, 0, 0],
            HIDFormat.H10304: [0xFFFF, 0x7FFFF, 0, 0],
            HIDFormat.P10004: [0x1FFF, 0x3FFFF, 0, 0],
            HIDFormat.HGEN37: [0, 0xFFFFFFFF, 0, 0],
            HIDFormat.MDI37: [0xF, 0x1FFFFFFF, 0, 0],
        }
        limit = limits.get(HIDFormat(format))
        if limit is None:
            return True
        if fc is not None and fc > limit[0]:
            raise ArgsParserError(
                f"{HIDFormat(format)}: Facility Code must between 0 to {limit[0]}"
            )
        if cn is not None and cn > limit[1]:
            raise ArgsParserError(
                f"{HIDFormat(format)}: Card Number must between 0 to {limit[1]}"
            )
        if il is not None and il > limit[2]:
            raise ArgsParserError(
                f"{HIDFormat(format)}: Issue Level must between 0 to {limit[2]}"
            )
        if oem is not None and oem > limit[3]:
            raise ArgsParserError(
                f"{HIDFormat(format)}: OEM must between 0 to {limit[3]}"
            )

    def before_exec(self, args: argparse.Namespace):
        if super().before_exec(args):
            format = HIDFormat.H10301.value
            if args.format is not None:
                format = HIDFormat[args.format].value
            LFHIDIdArgsUnit.check_limits(format, args.fc, args.cn, args.il, args.oem)
            return True
        return False

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError()

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError()


class LFHIDIdReadArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        formats = [x.name for x in HIDFormat]
        parser.add_argument(
            "-f",
            "--format",
            type=str,
            required=False,
            help="HIDProx card format hint",
            metavar="",
            choices=formats,
        )
        return parser

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError()

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError()


class LFIOProxIdArgsUnit(DeviceRequiredUnit):
    """
    IOProx identity arguments:
      --ver <int>  version (0-255)
      --fc  <int>  facility (0-255)
      --cn  <int>  card number (0-65535)
      --raw8 <hex8> raw 8 bytes hex, e.g. 007854E03A5D65AB
    """

    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "--ver", type=int, required=False, help="ioProx version", metavar="<int>"
        )
        parser.add_argument(
            "--fc",
            type=str,
            required=False,
            help="ioProx facility code, e.g., 83 or 0x53",
            metavar="<str>",
        )
        parser.add_argument(
            "--cn",
            type=int,
            required=required,
            help="ioProx card number",
            metavar="<int>",
        )
        parser.add_argument(
            "--raw8",
            type=str,
            required=False,
            help="ioProx raw 8 bytes hex ( e.g. 00AABBCCDDEEFF55 )",
            metavar="<hex8>",
        )
        return parser

    @staticmethod
    def _check_u8(name: str, v: int):
        if v < 0 or v > 0xFF:
            raise ArgsParserError(f"{name} must be 0..255")

    @staticmethod
    def _check_u16(name: str, v: int):
        if v < 0 or v > 0xFFFF:
            raise ArgsParserError(f"{name} must be 0..65535")

    @staticmethod
    def parse_raw8(raw8: str) -> bytes:
        s = raw8.replace(" ", "").replace("0x", "").strip()
        b = bytes.fromhex(s)
        if len(b) != 8:
            raise ArgsParserError(
                "ioProx --raw must be exactly 8 bytes ( 16 hex chars ), e.g. 007854E03A5D65AB"
            )
        return b

    @staticmethod
    def checksum5(b1, b2, b3, b4, b5) -> int:
        return (0xFF - ((b1 + b2 + b3 + b4 + b5) & 0xFF)) & 0xFF

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False

        # validate if provided
        if args.ver is not None:
            self._check_u8("version", args.ver)
        if args.fc is not None:
            val = int(args.fc, 0)
            self._check_u8("facility", val)
            args.fc = val
        if args.cn is not None:
            self._check_u16("card number", args.cn)

        # if raw is present, validate it
        if args.raw8 is not None:
            self.parse_raw8(args.raw8)

        return True


class LFIOProxReadArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "-v", "--verbose", action="store_true", help="Verbose output"
        )
        return parser


class LFParadoxIdArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "--id", type=str, required=False, help="Paradox tag data ( 6 bytes hex )", metavar="<hex>"
        )
        parser.add_argument(
            "--fc", type=int, required=False, help="Paradox facility code ( 0-255 )", metavar="<dec>"
        )
        parser.add_argument(
            "--cn", type=int, required=False, help="Paradox card number ( 0-65535 )", metavar="<dec>"
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        if args.id is not None and (args.fc is not None or args.cn is not None):
            raise ArgsParserError("Use either --id or --fc/--cn, not both")
        if args.id is not None and not re.match(r"^[a-fA-F0-9]{12}$", args.id):
            raise ArgsParserError("ID must include 12 HEX symbols")
        if (args.fc is None) != (args.cn is None):
            raise ArgsParserError("--fc and --cn must be given together")
        if args.fc is not None and not 0 <= args.fc <= 0xFF:
            raise ArgsParserError("--fc must be 0-255")
        if args.cn is not None and not 0 <= args.cn <= 0xFFFF:
            raise ArgsParserError("--cn must be 0-65535")
        return True

    @staticmethod
    def resolve_id_bytes(args: argparse.Namespace) -> bytes:
        """Resolve --id or --fc/--cn into the 6-byte Paradox data blob."""
        if args.id is not None:
            return bytes.fromhex(args.id)
        if args.fc is not None and args.cn is not None:
            return paradox_encode_fields(args.fc, args.cn)
        return None


class LFVikingIdArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "--id", type=str, required=required, help="Viking tag id", metavar="<hex>"
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        if args.id is None or not re.match(r"^[a-fA-F0-9]{8}$", args.id):
            raise ArgsParserError("ID must include 8 HEX symbols")
        return True

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError("Please implement this")

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


class LFJablotronIdArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "--id",
            type=str,
            required=required,
            help="Jablotron tag id ( 5 bytes hex )",
            metavar="<hex>",
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        if args.id is None or not re.match(r"^[a-fA-F0-9]{10}$", args.id):
            raise ArgsParserError("ID must include 10 HEX symbols ( 5 bytes )")
        return True

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError("Please implement this")

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


class LFFdxbIdArgsUnit(DeviceRequiredUnit):
    """Argument parser for FDX-B: 26 hex chars = 13 bytes (destuffed frame)."""

    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "--id",
            type=str,
            required=required,
            help="FDX-B frame ( 13 bytes hex: national_id[5] + country[2] + crc[2] + reserved[4] )",
            metavar="<hex>",
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        if args.id is None or not re.match(r"^[a-fA-F0-9]{26}$", args.id):
            raise ArgsParserError("FDX-B ID must include 26 HEX symbols ( 13 bytes )")
        # Structural sanity: the CRC-16 in bytes 8-9 must cover bytes 0-7.
        # A hand-edited ID whose CRC no longer matches will not round-trip and
        # may be rejected by third-party readers.  Warn rather than block, so a
        # deliberately malformed frame can still be written for testing, unless
        # the frame is also unreadable by our own decoder (see _fdxb_frame_ok).
        frame = bytes.fromhex(args.id)
        ok, reason = _fdxb_frame_ok(frame)
        if not ok:
            raise ArgsParserError(f"FDX-B frame invalid: {reason}")
        return True

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError("Please implement this")

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


class LFIdteckIdArgsUnit(DeviceRequiredUnit):
    """Argument parser for IDTECK: 16-hex = full 64-bit frame (preamble + payload)."""

    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        parser.add_argument(
            "--id",
            type=str,
            required=required,
            help="IDTECK frame in hex: 16 chars for the full 64-bit frame, or "
            "8 chars for the 32-bit payload only ( preamble 4944544B is auto-prepended ).",
            metavar="<hex>",
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        if args.id is None:
            # No id provided: the caller (e.g. econfig in readback form) is
            # allowed to proceed without one. Subcommands that require an id
            # declare it with required=True on the parser argument.
            return True
        if re.match(r"^[a-fA-F0-9]{16}$", args.id):
            pass
        elif re.match(r"^[a-fA-F0-9]{8}$", args.id):
            args.id = IDTECK_PREAMBLE_HEX + args.id
        else:
            raise ArgsParserError("ID must be 8 or 16 HEX symbols")

        # Informational checksum check: some readers validate a checksum on
        # the payload; emit a warning when it does not match the computed
        # value but do not block the operation, since not all IDTECK readers
        # enforce it.
        info = _idteck_frame_info(bytes.fromhex(args.id))
        if not info["preamble_valid"]:
            print(
                f"{color_string((CR, 'WARNING'))}: frame preamble {info['preamble_hex']} "
                f"is not the IDTECK {IDTECK_PREAMBLE_HEX} — reader will likely reject it"
            )
        if not info["checksum_valid"]:
            print(
                f"{color_string((CY, 'note'))}: payload checksum 0x{info['checksum']:02X} "
                f"does not match computed 0x{info['checksum_expected']:02X} "
                f"( some readers ignore this, some may reject )"
            )
        return True

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError("Please implement this")

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


# --- LF helpers + command classes ---


@lf_fdxb.command("read")
class LFFdxbRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan FDX-B animal tag ( 134.2 kHz ) and print id"
        parser.add_argument(
            "--raw", action="store_true", help="also print the raw 13-byte frame"
        )
        parser.add_argument(
            "-@",
            dest="continuous",
            action="store_true",
            help="continuous scan until a key is pressed ( helps locate an implant )",
        )
        return parser

    def _print_result(self, resp, show_raw: bool) -> bool:
        if not resp or not hasattr(resp, "parsed") or resp.parsed is None:
            return False
        tag_type, frame = resp.parsed
        _print_fdxb(frame)
        if show_raw:
            print(f"  Raw frame  : {frame.hex()}")
        return True

    def on_exec(self, args: argparse.Namespace):
        if not args.continuous:
            if not self._print_result(self.cmd.fdxb_scan(), args.raw):
                print(" No FDX-B tag found")
            return

        # Continuous mode: rescan until the user presses a key.  A hit does
        # not stop the loop -- sweeping past the implant should keep printing
        # so the strongest position is easy to find.
        print("[=] Press <Enter> to stop")
        try:
            while not self._key_pressed():
                if not self._print_result(self.cmd.fdxb_scan(), args.raw):
                    # brief spacer so the terminal shows scanning is live
                    print(" ...", end="\r")
        except KeyboardInterrupt:
            pass
        print()

    @staticmethod
    def _key_pressed() -> bool:
        """Non-blocking check for any keypress, portable across OSes."""
        if sys.platform == "win32":
            import msvcrt

            if msvcrt.kbhit():
                msvcrt.getch()
                return True
            return False
        import select

        dr, _, _ = select.select([sys.stdin], [], [], 0)
        if dr:
            sys.stdin.readline()
            return True
        return False


@lf_fdxb.command("write")
class LFFdxbWriteT55xx(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write FDX-B frame to T55xx ( by fields, or raw --id )"
        parser.add_argument(
            "--country",
            type=int,
            metavar="<0-1023>",
            help="country/manufacturer code ( ISO 3166 numeric, e.g. 208 for Denmark )",
        )
        parser.add_argument(
            "--national",
            type=int,
            metavar="<id>",
            help="national ID, up to 274877906943 ( 38-bit )",
        )
        parser.add_argument(
            "--animal",
            type=int,
            default=1,
            choices=(0, 1),
            help="animal flag ( default 1 )",
        )
        parser.add_argument(
            "--extended",
            type=lambda x: int(x, 0),
            default=0,
            metavar="<0-0xFFFFFF>",
            help="optional 24-bit extended data ( default 0 )",
        )
        parser.add_argument(
            "--id",
            type=str,
            metavar="<hex>",
            help="raw 26-hex frame instead of fields ( advanced; not validated for reserved bits )",
        )
        return parser

    def _resolve_frame(self, args) -> bytes:
        """Field args take priority; fall back to raw --id.  Returns 13 bytes."""
        if args.country is not None or args.national is not None:
            if args.country is None or args.national is None:
                raise ArgsParserError(
                    "both --country and --national are required when building by fields"
                )
            return _fdxb_build_frame(
                args.country, args.national, args.animal, args.extended
            )
        if args.id is not None:
            if not re.match(r"^[a-fA-F0-9]{26}$", args.id):
                raise ArgsParserError("FDX-B --id must be 26 HEX symbols ( 13 bytes )")
            frame = bytes.fromhex(args.id)
            ok, reason = _fdxb_frame_ok(frame)
            if not ok:
                raise ArgsParserError(f"FDX-B frame invalid: {reason}")
            return frame
        raise ArgsParserError("provide --country and --national, or a raw --id")

    def on_exec(self, args: argparse.Namespace):
        data_bytes = self._resolve_frame(args)
        if not _fdxb_crc_ok(data_bytes):
            calc = _fdxb_crc16(data_bytes[0:8])
            print(
                f" [!] CRC-16 in frame does not match data ( expected 0x{calc:04x} ); "
                f"writing anyway, but the tag may not verify on other readers"
            )
        self.cmd.fdxb_write_to_t55xx(data_bytes)
        print(f" - FDX-B frame: {data_bytes.hex().upper()} written to T55xx")


@lf_fdxb.command("clone")
class LFFdxbClone(LFFdxbWriteT55xx):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = super().args_parser()
        parser.description = "Clone FDX-B animal tag to T55xx ( alias for 'write' )"
        return parser

    def on_exec(self, args: argparse.Namespace):
        data_bytes = self._resolve_frame(args)
        if not _fdxb_crc_ok(data_bytes):
            calc = _fdxb_crc16(data_bytes[0:8])
            print(
                f" [!] CRC-16 in frame does not match data ( expected 0x{calc:04x} ); "
                f"cloning anyway, but the tag may not verify on other readers"
            )
        self.cmd.fdxb_write_to_t55xx(data_bytes)
        print(f" - FDX-B clone complete: {data_bytes.hex().upper()}")


@lf_fdxb.command("econfig")
class LFFdxbEconfig(SlotIndexArgsAndGoUnit, DeviceRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        # same field/--id arguments as 'lf fdxb write'
        parser = LFFdxbWriteT55xx.args_parser(self)
        parser.description = (
            "Get or set the emulated FDX-B frame on a slot. "
            "Provide --country/--national or --id to set; omit to read back."
        )
        self.add_slot_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if (
            args.id is not None
            or args.country is not None
            or args.national is not None
        ):
            frame = LFFdxbWriteT55xx._resolve_frame(self, args)
            if not _fdxb_crc_ok(frame):
                calc = _fdxb_crc16(frame[0:8])
                print(
                    f" [!] CRC-16 in frame does not match data ( expected 0x{calc:04x} ); "
                    f"emulating anyway, readers may reject it"
                )
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.FDXB:
                print(f"{color_string((CR, 'WARNING'))}: Slot type not set to FDXB.")
            self.cmd.fdxb_set_emu_id(frame)
            print(" - Set FDX-B frame success.")
        else:
            frame = self.cmd.fdxb_get_emu_id()
            print(" - Get FDX-B frame success.")
            _print_fdxb(frame)
            print(f"Raw frame: {frame.hex().upper()}")


def _print_em410x(id_bytes):
    for line in lf_info.em410x_lines(
            bytes(id_bytes[:5]), hl=lambda x: color_string((CG, x)),
            hd=lambda x: color_string((CC, x))):
        print(line)


def _print_viking(id_bytes):
    raw = lf_info.viking_raw(bytes(id_bytes[:4]))
    print(f"Viking - Card {color_string((CG, bytes(id_bytes[:4]).hex().upper()))}, Raw: {raw.hex().upper()}")


def _print_jablotron(code):
    raw = lf_info.jablotron_raw(bytes(code[:5]))
    print(f"Jablotron - Card: {color_string((CG, str(jablotron_card_id(code))))}, Raw: {raw.hex().upper()}")
    print(f"Printed: {color_string((CG, lf_info.jablotron_printed(code)))}")


def _print_indala(raw):
    fc, cn = indala_decode_raw(bytes(raw[:8]))
    for line in lf_info.indala_lines(bytes(raw[:8]), fc, cn,
                                     hl=lambda x: color_string((CG, str(x)))):
        print(line)


def _print_fdxb(frame):
    frame = bytes(frame[:13])
    country = (int.from_bytes(frame[0:8], "little") >> 38) & 0x3FF
    for line in lf_info.fdxb_lines(
            frame, country, country_code_name(country), _fdxb_crc_ok(frame),
            hl=lambda x: color_string((CG, str(x))),
            ok=lambda x: color_string((CG, x)), bad=lambda x: color_string((CR, x))):
        print(line)


def _print_idteck(frame):
    frame = bytes(frame[:8])
    print(lf_info.idteck_line(
        frame, _idteck_frame_info(frame), hl=lambda x: color_string((CG, str(x))),
        ok=lambda x: color_string((CG, x)), bad=lambda x: color_string((CR, x))))


def _print_ioprox(ver, fc, cn, raw8):
    print(lf_info.ioprox_line(
        ver, fc, cn, bytes(raw8), hl=lambda x: color_string((CG, x)),
        ok=lambda x: color_string((CG, x)), bad=lambda x: color_string((CR, x))))



# pm3 t55xx_trace_mfc[]: Atmel, Silicon Craft, Tendyron
_T55_TRACE_MFC = (0x15, 0x39, 0x65)


def _t55_trace_match(bits):
    """pm3 t55xx_trace_preamble_match(): ACL 0xE0 + MFC, repeating every 32 or 64
    bits. A single hit also counts if the stream is periodic at 32/64 (a 2048
    sample capture at RF/32 holds only 64 bits)."""
    inv = "".join("1" if c == "0" else "0" for c in bits)
    n = len(bits)
    for s in (bits, inv):
        for mfc in _T55_TRACE_MFC:
            pre = f"11100000{mfc:08b}"
            i = s.find(pre)
            if i < 0:
                continue
            if s.find(pre, i + 1) - i in (32, 64):
                return True
            for p in (32, 64):
                if n - p >= 16 and all(s[k] == s[k + p] for k in range(n - p)):
                    return True
    return False


def _t55_p1_sources(cmd, rf, modcode, dl=0):
    """Page 1 block 1 bit strings at this rate: firmware edge decode, plus the
    amplitude decode for Manchester."""
    srcs = []
    n, items = cmd.lf_t55xx_read(1, rf, None, True, modulation=modcode, dl_mode=dl)
    if items:
        srcs.append("".join("1" if b else "0" for b in items))
    if modcode == 0:
        n, samples = cmd.lf_t55xx_read(1, rf, None, True, adc=True, dl_mode=dl)
        b = _t55_amplitude_bits(samples, rf) if n else ""
        if b:
            srcs.append(b)
    return srcs


def _t55_try_detect_p1(cmd, rates):
    """pm3 tryDetectP1(): read page 1 block 1 (trace data), no password, and match
    the trace preamble. Manchester and biphase only; FSK/PSK/NRZ tags are missed."""
    for rf in rates:
        for modcode in (0, 1):
            try:
                srcs = _t55_p1_sources(cmd, rf, modcode)
            except UnexpectedResponseError:
                continue
            if any(_t55_trace_match(b) for b in srcs):
                return True
    return False


def _t55_try_detect_b0(cmd, rates):
    """Block 0 config lock, as `lf t55xx detect`: covers tags whose page 1 trace
    block has no known preamble. No password."""
    for rf in rates:
        for modcode, want in ((0, (8,)), (1, (16, 24)), (2, (4, 5, 6, 7))):
            try:
                srcs = _t55_detect_sources(cmd, rf, None, modcode)
            except UnexpectedResponseError:
                continue
            if any(_t55_lock_config(b, rf, want, allow_single=(modcode == 2)) for b in srcs):
                return True
    return False


# T5577 rates this firmware clones each type at, Manchester/biphase only
# (t55xx.h); FSK/PSK/NRZ types have no entry.
_T55_CLONE_RATE = {
    TagSpecificType.EM410X: 64, TagSpecificType.EM410X_16: 64,
    TagSpecificType.EM410X_32: 64, TagSpecificType.EM410X_64: 64,
    TagSpecificType.EM410X_ELECTRA: 64, TagSpecificType.Viking: 32,
    TagSpecificType.Jablotron: 64, TagSpecificType.FDXB: 32,
}


# `lf t55xx detect` rates, most common first
_T55_SEARCH_RATES = (32, 64, 16, 50, 40, 128, 100, 8)


def _lf_check_chiptype(cmd, rates):
    """pm3 check_chiptype(): EM4x05/EM4x69 first, then T55xx."""
    try:
        cmd.em4x05_scan(0)
        print(f"Chipset... {color_string((CG, 'EM4x05 / EM4x69'))}")
        print("Hint: Try `lf em 4x05` commands")
        return True
    except UnexpectedResponseError:
        pass
    if _t55_try_detect_p1(cmd, [r for r in rates if r in (32, 64)]) or _t55_try_detect_b0(cmd, rates):
        print(f"Chipset... {color_string((CG, 'T55xx'))}")
        print("Hint: Try `lf t55xx` commands")
        return True
    return False


@lf.command("search")
class LFSearch(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Search for any supported LF tag — tries every decoder in turn ( PM3-style ) and reports the first match"
        return parser

    def on_exec(self, args: argparse.Namespace):
        tag_type, id_bytes = self.cmd.lf_search()
        if tag_type is None:
            if not _lf_check_chiptype(self.cmd, _T55_SEARCH_RATES):
                print(color_string((CR, "No known LF tag found")))
            return
        self._print_tag(tag_type, id_bytes)
        rf = _T55_CLONE_RATE.get(tag_type)
        if rf:
            _lf_check_chiptype(self.cmd, (rf,))

    def _print_tag(self, tag_type, id_bytes):
        # HID Prox does not report a raw id: the firmware hands back the already
        # decoded wiegand card (see hidprox_get_data()), so print the same fields
        # as 'lf hid prox read' instead of hexdumping the struct.
        if tag_type == TagSpecificType.HIDProx:
            format, fc, cn1, cn2, il, oem = struct.unpack(">BIBIBH", id_bytes[:13])
            cn = (cn1 << 32) + cn2
            print(f"HIDProx/{HIDFormat(format)}")
            if fc > 0:
                print(f" FC: {color_string((CG, fc))}")
            if il > 0:
                print(f" IL: {color_string((CG, il))}")
            if oem > 0:
                print(f" OEM: {color_string((CG, oem))}")
            print(f" CN: {color_string((CG, cn))}")
            return
        if tag_type == TagSpecificType.IDTECK and len(id_bytes) == 8:
            _print_idteck(id_bytes)
            return
        if tag_type == TagSpecificType.FDXB and len(id_bytes) >= 13:
            _print_fdxb(id_bytes)
            return
        if tag_type == TagSpecificType.EM410X_ELECTRA and len(id_bytes) == 13:
            _print_em410x(id_bytes[:5])
            print(f"Electra epilogue   : {bytes(id_bytes[5:]).hex().upper()}")
            return
        # PAC hands back the 8 ASCII characters of the card number, not a binary
        # id; hexdumping them prints the ASCII codes. Show the same fields as
        # 'lf pac read'.
        if tag_type == TagSpecificType.PAC and len(id_bytes) == 8:
            card_id_ascii = "".join(
                chr(b) if 0x20 <= b < 0x7F else "." for b in id_bytes
            )
            raw = pac_encode_raw(bytes(id_bytes))
            print(
                f" PAC/Stanley - CN: {color_string((CG, card_id_ascii))} | Raw: {raw.hex().upper()}"
            )
            return
        # Indala hands back the raw 64-bit frame; show the decoded FC/CN
        # alongside it rather than only the raw hex, same as 'lf indala read'.
        if tag_type == TagSpecificType.Indala and len(id_bytes) == 8:
            _print_indala(id_bytes)
            return
        if tag_type in (TagSpecificType.EM410X, TagSpecificType.EM410X_16,
                        TagSpecificType.EM410X_32, TagSpecificType.EM410X_64) \
                and len(id_bytes) == 5:
            _print_em410x(id_bytes)
            return
        if tag_type == TagSpecificType.Viking and len(id_bytes) == 4:
            _print_viking(id_bytes)
            return
        if tag_type == TagSpecificType.Jablotron and len(id_bytes) == 5:
            _print_jablotron(id_bytes)
            return
        if tag_type == TagSpecificType.ioProx and len(id_bytes) >= 12:
            ver, fc, cn, raw8 = struct.unpack(">BBH8s", id_bytes[:12])
            _print_ioprox(ver, fc, cn, raw8)
            return
        print(
            f"{color_string((CG, str(tag_type)))}: {color_string((CG, id_bytes.hex()))}"
        )


@lf_em_410x.command("read")
class LFEMRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan em410x tag and print id"
        return parser

    def on_exec(self, args: argparse.Namespace):
        data = self.cmd.em410x_scan()
        if len(data[1]) == 5:
            _print_em410x(data[1])
            return
        print(f"{TagSpecificType(data[0])}: {color_string((CG, data[1].hex()))}")


@lf_em_410x.command("write")
class LFEM410xWriteT55xx(LFEMIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write em410x id to t55xx"
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        id_hex = args.id
        if len(id_hex) not in (10, 26):
            raise ArgsParserError(
                "Writing to T55xx supports 5-byte EM410X ( 10 hex ) or 13-byte Electra ( 26 hex ) IDs."
            )
        id_bytes = bytes.fromhex(id_hex)
        # raises on non-OK status (expect_response)
        self.cmd.em410x_write_to_t55xx(id_bytes)
        print(f" - EM410x ID write sent: {id_hex} ( verify with `lf em 410x read` )")


def _t55_hex4(s: str, name: str) -> bytes:
    """Parse exactly 4 hex bytes, or raise a clean ArgsParserError."""
    try:
        b = bytes.fromhex(s)
    except ValueError:
        raise ArgsParserError(f"{name} must be 8 hex digits ( 4 bytes )")
    if len(b) != 4:
        raise ArgsParserError(f"{name} must be 8 hex digits ( 4 bytes )")
    return b


def _t55_amplitude_halfbits(samples, rf_n):
    """Binarize a SAADC amplitude capture and recover the half-bit level stream
    with a phase-locked sampler. Half-cell = rf_n/2 samples (SAADC samples once
    per carrier cycle), known a priori. The half-bit level is a majority vote at
    the cell centre, and the clock re-anchors on the nearest real transition each
    cell, so run-length jitter and stretched/merged runs in the settling region
    don't slip Manchester phase (the RLE round(run/unit) approach did). Returns
    the half-bit list, or []."""
    n = len(samples)
    if n < 96:
        return []
    lo, hi = min(samples), max(samples)
    if hi - lo < 8:
        return []
    thr = (lo + hi) / 2.0
    b = [1 if s >= thr else 0 for s in samples]
    hb_len = max(2, rf_n // 2)
    edges = [i for i in range(1, n) if b[i] != b[i - 1]]
    if not edges:
        return []
    win = max(2, hb_len // 3)
    pos = edges[0]  # anchor phase on the first transition
    hb = []
    while pos + hb_len <= n:
        c = pos + hb_len // 2
        seg = b[max(0, c - win) : c + win + 1]
        hb.append(1 if sum(seg) * 2 >= len(seg) else 0)
        nb = pos + hb_len
        cand = [e for e in edges if abs(e - nb) <= hb_len // 3]
        pos = min(cand, key=lambda e: abs(e - nb)) if cand else nb
    return hb


def _t55_manchester_decode(hb, off):
    """Manchester-decode a half-bit stream from a start phase, with phase-slip
    resync. Returns (bitstring, violations)."""
    bits, viol, i = [], 0, off
    while i + 1 < len(hb):
        a, d = hb[i], hb[i + 1]
        if a == 1 and d == 0:
            bits.append(1)
            i += 2
        elif a == 0 and d == 1:
            bits.append(0)
            i += 2
        else:
            viol += 1
            i += 1  # slip one half-cell to resync
    return "".join(map(str, bits)), viol


def _t55_amplitude_bits(samples, rf_n):
    """Decode the amplitude capture to a bitstring (lower-violation phase)."""
    hb = _t55_amplitude_halfbits(samples, rf_n)
    if not hb:
        return ""
    s0, v0 = _t55_manchester_decode(hb, 0)
    s1, v1 = _t55_manchester_decode(hb, 1)
    return s0 if v0 <= v1 else s1


def _t55_fsk_bits(samples, rf_n, fc_lo=8, fc_hi=10):
    """Demodulate a SAADC amplitude capture of an FSK T55xx block into a data
    bitstring. RF/n carrier cycles per data bit; each bit is a burst of one of two
    field clocks. The SAADC samples once per carrier cycle, so the envelope
    oscillates at the field clock and the rising-edge interval IS the field-clock
    period in carrier cycles. 125kHz FSK uses fixed clocks fc/8 and fc/10 (ioProx,
    HID); classify each interval against the 8/10 split rather than discovering the
    clocks (robust to the asymmetric real waveform), then accumulate carrier cycles
    and emit one bit per RF/n, voting by cycle count so bit-boundary jitter averages
    out. Long clock (fc/10) -> '1', short (fc/8) -> '0'. Returns '' unless the
    capture is genuinely two-frequency, so Manchester/biphase stay unaffected. 32-bit
    framing and polarity are resolved downstream by _t55_lock_config/_t55_stream_block."""
    n = len(samples)
    if rf_n is None or n < rf_n * 4:
        return ""
    lo, hi = min(samples), max(samples)
    if hi - lo < 8:
        return ""
    thr = (lo + hi) / 2.0
    b = [1 if s >= thr else 0 for s in samples]
    rises = [i for i in range(1, n) if b[i] and not b[i - 1]]
    if len(rises) < 4:
        return ""
    iv = [rises[i + 1] - rises[i] for i in range(len(rises) - 1)]
    split = (fc_lo + fc_hi) / 2.0
    # Require both clocks present (minority >= 5%), else it isn't FSK.
    band = [w for w in iv if fc_lo - 2 <= w <= fc_hi + 3]
    if len(band) < 4:
        return ""
    longs = sum(1 for w in band if w >= split)
    shorts = len(band) - longs
    if min(longs, shorts) < max(4, len(band) // 20):
        return ""  # one dominant period: not FSK
    out, acc, vote = [], 0.0, 0.0
    for w in iv:
        cl = 1 if w >= split else 0
        acc += w
        vote += cl * w
        while acc >= rf_n:
            frac = vote / acc if acc else 0.0
            out.append("1" if frac >= 0.5 else "0")
            vote -= frac * rf_n
            acc -= rf_n
    if acc >= rf_n * 0.5:  # flush a trailing >= half-bit of signal
        out.append("1" if (vote / acc if acc else 0.0) >= 0.5 else "0")
    return "".join(out)


def _t55_find_word(samples, word_bytes, rf_n):
    """Search both half-bit phases and both Manchester polarities for a 32-bit
    word. Returns (polarity, bit_offset) or None."""
    hb = _t55_amplitude_halfbits(samples, rf_n)
    if not hb:
        return None
    target = "".join(f"{x:08b}" for x in word_bytes)
    for off in (0, 1):
        s, _ = _t55_manchester_decode(hb, off)
        if target in s:
            return ("normal", s.index(target))
        inv = "".join("1" if ch == "0" else "0" for ch in s)
        if target in inv:
            return ("inverted", inv.index(target))
    return None


def _t55_stream_block(bits):
    """A T55xx block is 32 bits and the tag streams it repeatedly, so a correct
    read is one 32-bit period — not the whole demodulated smear. Find the
    smallest repeating period in the bitstream and return (period_bits,
    period_bitstring). period_bits == 32 means a clean block; a proper divisor
    of 32 (e.g. 16) means the read-back collapsed to a shorter period (the known
    dense-word framing issue) and is NOT a trustworthy 32-bit value. Returns
    (None, None) if no stable period is found."""
    n = len(bits)
    if n < 16:
        return None, None
    # Skip a long constant settling lead-in (the field-on ramp demodulates as one
    # sustained level and otherwise dominates the period search).
    lead = 1
    while lead < n and bits[lead] == bits[0]:
        lead += 1
    if lead > 48:
        bits = bits[lead:]
        n = len(bits)
        if n < 16:
            return None, None
    for p in range(8, min(33, n // 2 + 1)):
        agree = sum(1 for i in range(n - p) if bits[i] == bits[i + p])
        if agree / (n - p) >= 0.92:
            return p, bits[:p]
    return None, None


# T5577 block-0 (configuration) decode, field layout per PM3 SetConfigWithBlock0Ex
# (RfidResearchGroup/proxmark3 client/src/cmdlft55xx.c). Verified against known
# configs 0x000880E0 (Manchester RF/32, maxblock 7) and 0x00148040 (em410x:
# Manchester RF/64, maxblock 2).
_T55_MOD = {
    0: "DIRECT ( ASK/NRZ )",
    1: "PSK1",
    2: "PSK2",
    3: "PSK3",
    4: "FSK1",
    5: "FSK2",
    6: "FSK1a",
    7: "FSK2a",
    8: "Manchester",
    16: "Biphase",
    24: "Biphase-a ( CDP )",
}
_T55_BITRATE = [8, 16, 32, 40, 50, 64, 100, 128]  # 3-bit non-extended dbr index

# Detected config from `lf t55xx detect`, used as the default RF for `read`.
_T55_DETECTED = {"rf": None, "mod": "manchester", "maxblock": 7, "pwd_set": False, "pwd": None, "dl": 0}

_T55_DL_NAMES = ("fixed bit length", "long leading reference", "leading zero",
                 "1 of 4 coding")


def _t55_add_dl_args(parser):
    """--r0..--r3 downlink selectors, as in PM3."""
    parser.add_argument("--r0", action="store_true", help="downlink - fixed bit length")
    parser.add_argument("--r1", action="store_true",
                        help="downlink - long leading reference")
    parser.add_argument("--r2", action="store_true", help="downlink - leading zero")
    parser.add_argument("--r3", action="store_true",
                        help="downlink - 1 of 4 coding reference")


def _t55_dl(args):
    """Downlink mode from --rN, else the one `detect` last used."""
    if sum((args.r0, args.r1, args.r2, args.r3)) > 1:
        raise ArgsParserError("Error multiple downlink encoding")
    if args.r0:
        return 0
    if args.r1:
        return 1
    if args.r2:
        return 2
    if args.r3:
        return 3
    return _T55_DETECTED["dl"]


def _t55_parse_block0(b0):
    """Decode a T5577 block-0 config word into its fields."""
    extend = (b0 >> 17) & 0x01  # X-mode / extended bit-rate
    if extend:
        dbr = (b0 >> 18) & 0x3F  # extended rate table differs
        rf = None
    else:
        dbr = (b0 >> 18) & 0x07
        rf = _T55_BITRATE[dbr]
    modulation = (b0 >> 12) & 0x1F
    return {
        "block0": b0,
        "extend": bool(extend),
        "rf": rf,
        "dbr": dbr,
        "modulation": modulation,
        "mod_name": _T55_MOD.get(modulation, f"0x{modulation:02X} (unknown)"),
        "maxblock": (b0 >> 5) & 0x07,
        "pwd": bool((b0 >> 4) & 1),
        "st": bool((b0 >> 3) & 1),
        "inverted": bool((b0 >> 1) & 1),
    }


def _t55_decode_bits(cmd, block, rf, pwd, page1, modulation, dl=0):
    """Return the raw demodulated bit STRING for a block before any 32-bit framing
    (modulation 0 = Manchester via SAADC amplitude host decode; 1 = biphase via the
    firmware diphase_feed demod), or "" on failure."""
    if modulation == 1:
        n, items = cmd.lf_t55xx_read(block, rf, pwd, page1, modulation=1, dl_mode=dl)
        return "".join("1" if b else "0" for b in items) if items else ""
    n, samples = cmd.lf_t55xx_read(block, rf, pwd, page1, adc=True, dl_mode=dl)
    if n == 0:
        return ""
    return _t55_amplitude_bits(samples, rf) or ""


def _t55_cfg_ok(seg, rf, want_mods):
    """Parse a 32-bit window and accept it iff it is a self-consistent config:
    modulation in want_mods, bitrate == the rf we demodulated at, not extended,
    sane maxblock. The rf self-consistency is what rejects rotations that happen to
    parse to some other modulation/rate. Returns (block0, fields) or None."""
    f = _t55_parse_block0(int(seg, 2))
    if (f["modulation"] in want_mods and not f["extend"]
            and f["rf"] == rf and f["maxblock"] >= 1):
        return int(seg, 2), f
    return None


def _t55_lock_config(bits, rf, want_mods, allow_single=False):
    """Slide a 32-bit window over the stream and return (block0, fields, inverted)
    for the first window that REPEATS (== the next 32 bits) AND parses to a config
    whose modulation is in want_mods, bitrate == rf, not extended. The repeat
    requirement skips the settling lead-in, tolerates block rotation, and rejects
    streaming tags (FDX-B) that never present a repeating 32-bit config block.
    Mirrors PM3's stride-locked framing.
    allow_single: FSK at RF/64 fills the 2048-sample ADC buffer with a single config
    word (no second copy to match against), so when the repeat search finds nothing,
    fall back to a 32-rotation ring search of one word, validated by the same
    rf self-consistency. Returns None if nothing matches."""
    if not bits:
        return None
    n = len(bits)
    for i in range(n - 64):
        for inv in (0, 1):
            seg = bits[i : i + 32]
            nxt = bits[i + 32 : i + 64]
            if inv:
                seg = "".join("1" if c == "0" else "0" for c in seg)
                nxt = "".join("1" if c == "0" else "0" for c in nxt)
            if seg != nxt:
                continue
            ok = _t55_cfg_ok(seg, rf, want_mods)
            if ok:
                return ok[0], ok[1], inv
    if allow_single and n >= 32:
        ring = bits + bits
        for rot in range(32):
            for inv in (0, 1):
                seg = ring[rot : rot + 32]
                if inv:
                    seg = "".join("1" if c == "0" else "0" for c in seg)
                ok = _t55_cfg_ok(seg, rf, want_mods)
                if ok:
                    return ok[0], ok[1], inv
    return None


def _t55_block_sources(cmd, block, rf, pwd, page1, dl=0):
    """Manchester candidate bit strings for any block: firmware EDGE decode first
    (sparse words like a config block defeat the amplitude decoder's phase
    ambiguity), then the SAADC amplitude decode for dense words. Mirrors
    _t55_detect_sources, which is block-0 only."""
    out = []
    n, items = cmd.lf_t55xx_read(block, rf, pwd, page1, modulation=0, dl_mode=dl)
    if items:
        out.append("".join("1" if b else "0" for b in items))
    n, samples = cmd.lf_t55xx_read(block, rf, pwd, page1, adc=True, dl_mode=dl)
    if n:
        b = _t55_amplitude_bits(samples, rf)
        if b:
            out.append(b)
        # FSK fallback: returns "" unless the envelope is genuinely two-frequency,
        # so ASK/Manchester tags are unaffected; lets an FSK tag's blocks read.
        fb = _t55_fsk_bits(samples, rf)
        if fb:
            out.append(fb)
    return out


# --- Envelope-response oracle (best-effort password scoring) ----------------
# A password-gated read answers only on the correct password, so the SAADC
# envelope carries tag modulation (correct) or just carrier + noise (wrong). The
# decode oracle (_t55_read_word) needs a clean 32-bit Manchester period and so
# misses weak or odd-rate responses; this scores the raw envelope against a
# silent baseline taken from deliberately-wrong passwords. Best effort: the score
# ranks how strongly the tag answered, it is not a clean-decode proof.

# A response is coherent envelope modulation (variance over the silent baseline
# by this ratio, transition rate near the expected half-cell rate). Noise is low
# variance and transitions far too often; a DC step too seldom.
_T55_ENV_RATIO = 3.0
# Wrong-password sentinels for the silent baseline. Three cuts the odds that a
# real password happens to match one.
_T55_ENV_SENTINELS = (0x5A5A5A5A, 0xA5A5A5A5, 0x0F1E2D3C)


def _t55_env_metrics(samples, rf):
    """(variance, coherent) of a SAADC envelope past the field-on lead-in. A tag
    modulating at RF/n flips the envelope about every rf/2 samples, so a real
    response transitions near 2*len/rf times; noise crosses the midline far more
    often, a DC step far less. coherent gates that band."""
    if len(samples) < 160:
        return 0.0, False
    s = samples[96:]  # drop the field-on ramp
    lo, hi = min(s), max(s)
    mean = sum(s) / len(s)
    var = sum((x - mean) ** 2 for x in s) / len(s)
    if hi - lo < 4:  # essentially flat: no modulation
        return var, False
    mid = (lo + hi) / 2.0
    b = [1 if x >= mid else 0 for x in s]
    trans = sum(1 for i in range(1, len(b)) if b[i] != b[i - 1])
    expected = 2.0 * len(s) / rf
    coherent = 0.3 * expected <= trans <= 3.0 * expected
    return var, coherent


def _t55_env_capture(cmd, block, rf, pwd, page1, dl):
    """One password-gated envelope read -> (variance, coherent)."""
    n, samples = cmd.lf_t55xx_read(block, rf, pwd, page1, adc=True, dl_mode=dl)
    if not n:
        return 0.0, False
    return _t55_env_metrics(samples, rf)


def _t55_env_baseline(cmd, block, rf, page1, dl):
    """Silent baseline variance from wrong passwords -> (baseline, unprotected).
    unprotected flags a tag that modulates coherently for wrong passwords too:
    nothing to recover, and password frames to it risk a bad write."""
    vs, coh = [], []
    for sv in _T55_ENV_SENTINELS:
        v, c = _t55_env_capture(cmd, block, rf, sv.to_bytes(4, "big"), page1, dl)
        vs.append(v)
        coh.append(c)
    unprotected = sum(coh) >= 2
    silent = sorted(v for v, c in zip(vs, coh) if not c) or sorted(vs)
    base = silent[len(silent) // 2]  # median of the silent captures
    return max(base, 1.0), unprotected


def _t55_env_score(cmd, block, rf, pwd, page1, dl, base):
    """Envelope response score for one candidate: variance over the silent
    baseline, or 0.0 if the response is not coherent modulation."""
    v, coherent = _t55_env_capture(cmd, block, rf, pwd, page1, dl)
    if not coherent:
        return 0.0
    return v / base


def _t55_detect_sources(cmd, rf, pwd, modcode, dl=0):
    """Candidate demodulated bit strings for detecting block 0 at this rate. For
    Manchester, try the firmware EDGE decode first (block 0 is sparse, so the edge
    path is reliable and sidesteps the amplitude decoder's phase ambiguity on config
    words) plus the SAADC amplitude decode as a denser-config fallback. For biphase,
    the firmware diphase edge decode."""
    out = []
    if modcode == 0:
        n, items = cmd.lf_t55xx_read(0, rf, pwd, False, modulation=0, dl_mode=dl)
        if items:
            out.append("".join("1" if b else "0" for b in items))
        n, samples = cmd.lf_t55xx_read(0, rf, pwd, False, adc=True, dl_mode=dl)
        if n:
            b = _t55_amplitude_bits(samples, rf)
            if b:
                out.append(b)
    elif modcode == 1:
        n, items = cmd.lf_t55xx_read(0, rf, pwd, False, modulation=1, dl_mode=dl)
        if items:
            out.append("".join("1" if b else "0" for b in items))
    else:  # modcode 2: FSK, host-demodulated from the SAADC envelope
        n, samples = cmd.lf_t55xx_read(0, rf, pwd, False, adc=True, dl_mode=dl)
        if n:
            b = _t55_fsk_bits(samples, rf)
            if b:
                out.append(b)
    return out


def _t55_read_framed(cmd, block, rf, pwd, page1, modulation):
    """Read a block and frame it to its repeating unit -> (period, unit) or
    (None, None)."""
    bits = _t55_decode_bits(cmd, block, rf, pwd, page1, modulation)
    if not bits:
        return None, None
    return _t55_stream_block(bits)


def _t55_frame_block(bits):
    """Frame a demodulated stream to one 32-bit block: skip a long constant settling
    lead-in, then return (value, note) for the most common 32-bit window that repeats
    (== the next 32 bits) — any rotation of the true block, hence the caller's "may
    be rotated" note. Falls back to the shortest repeating period (flagging a
    collapse) when nothing repeats at 32; (None, None) if unusable."""
    n = len(bits)
    if n < 64:
        return None, None
    lead = 1
    while lead < n and bits[lead] == bits[0]:
        lead += 1
    if lead >= n:
        # whole stream is one level: an all-0 / all-1 block, not settling noise
        return (0xFFFFFFFF if bits[0] == "1" else 0), "constant block"
    if lead > 48:
        bits = bits[lead:]
        n = len(bits)
        if n < 64:
            return None, None
    reps = {}
    for i in range(n - 64):
        w = bits[i : i + 32]
        if w == bits[i + 32 : i + 64]:
            reps[w] = reps.get(w, 0) + 1
    if reps:
        return int(max(reps, key=reps.get), 2), "32-bit block"
    period, unit = _t55_stream_block(bits)
    if period is None:
        return None, None
    return (
        int((unit * (32 // period + 1))[:32], 2),
        f"{period}-bit period — repetitive value or dense-word collapse",
    )


def _t55_fsk_frame(samples, rf, block):
    """Frame an FSK (ioProx/HID) block from a SAADC capture. At RF/64 the 2048-sample
    buffer holds a single 32-bit word with no repeat, so block 0 is rotation-aligned
    to a self-consistent config; other blocks return the leading 32 bits (rotation and
    polarity unresolved, as the caller's note says). Returns (value, note, bits)."""
    bits = _t55_fsk_bits(samples, rf)
    if not bits or len(bits) < 32:
        return None, None, bits
    if block == 0:
        res = _t55_lock_config(bits, rf, (4, 5, 6, 7), allow_single=True)
        if res:
            return res[0], "FSK config ( rotation/polarity resolved )", bits
    return int(bits[:32], 2), "32-bit FSK word", bits


def _t55_pwd_safety(cmd, rf, pwd, modulation, dl):
    """PM3 safety check: a password command sent to a tag without the PWD bit
    can damage it. Returns True to use the password, False to read without,
    None to abort."""
    if _T55_DETECTED.get("pwd") == pwd and _T55_DETECTED["rf"] == rf:
        return True
    want = (16, 24) if modulation == 1 else (8,)
    srcs = []
    n, items = cmd.lf_t55xx_read(
        0, rf, None, False, modulation=modulation, downlink=True, dl_mode=dl
    )
    if items:
        srcs.append("".join("1" if b else "0" for b in items))
    if modulation == 0:
        n, samples = cmd.lf_t55xx_read(
            0, rf, None, False, adc=True, downlink=True, dl_mode=dl
        )
        if n:
            bits = _t55_amplitude_bits(samples, rf)
            if bits:
                srcs.append(bits)
    for bits in srcs:
        res = _t55_lock_config(bits, rf, want)
        if res:
            if res[1]["pwd"]:
                return True
            print(f"{CY} - Safety check: PWD bit is NOT set in config block. "
                  f"Reading without password...{C0}")
            return False
    print(f"{CY} - Safety check: Could not detect if PWD bit is set in config "
          f"block. Exits.{C0}")
    print(" - Hint: Consider using the override parameter to force read.")
    return None


def _t55_expect_match(bits, want):
    """True if the 32-bit `want` appears as a repeating window in any rotation or
    inverted polarity of the demodulated stream."""
    wb = format(want, "032b")
    cands = set()
    for base in (wb, "".join("1" if c == "0" else "0" for c in wb)):
        for r in range(32):
            cands.add(base[r:] + base[:r])
    n = len(bits)
    for i in range(n - 64):
        w = bits[i : i + 32]
        if w == bits[i + 32 : i + 64] and w in cands:
            return True
    return False


def _t55_frame_partial(bits, min_tail=24):
    """Like _t55_frame_block for a capture of about two blocks: the second copy
    may be cut short, so only min_tail bits of it must repeat the window."""
    n = len(bits)
    reps = {}
    for i in range(n - 32 - min_tail + 1):
        w = bits[i : i + 32]
        tail = bits[i + 32 : i + 64]
        if len(tail) >= min_tail and w.startswith(tail):
            reps[w] = reps.get(w, 0) + 1
    if not reps:
        return None, None
    return int(max(reps, key=reps.get), 2), "32-bit block, amplitude decode"


def _t55_expect_partial(bits, want, min_tail=24):
    """_t55_expect_match for a capture whose second block copy may be cut short."""
    wb = format(want, "032b")
    cands = set()
    for base in (wb, "".join("1" if c == "0" else "0" for c in wb)):
        for r in range(32):
            cands.add(base[r:] + base[:r])
    n = len(bits)
    for i in range(n - 32 - min_tail + 1):
        w = bits[i : i + 32]
        tail = bits[i + 32 : i + 64]
        if len(tail) >= min_tail and w.startswith(tail) and w in cands:
            return True
    return False


@lf_t55xx.command("write")
class LFT55xxWrite(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write a raw 32-bit word to a T55xx block"
        parser.add_argument(
            "-b",
            "--block",
            type=int,
            required=True,
            metavar="<0-7>",
            help="Block number ( 0-7 on page 0, 0-3 on page 1 )",
        )
        parser.add_argument(
            "-d",
            "--data",
            type=str,
            required=True,
            metavar="<hex>",
            help="32-bit data word, 4 hex bytes",
        )
        parser.add_argument(
            "-p",
            "--pwd",
            type=str,
            default=None,
            metavar="<hex>",
            help="Password, 4 hex bytes ( password-protected write )",
        )
        parser.add_argument("--pg1", action="store_true", help="Target page 1")
        _t55_add_dl_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        page1 = args.pg1
        max_block = 3 if page1 else 7
        if not (0 <= args.block <= max_block):
            raise ArgsParserError(
                f"block must be 0-{max_block} on page {'1' if page1 else '0'}"
            )
        dl = _t55_dl(args)
        word = _t55_hex4(args.data, "data")
        pwd = _t55_hex4(args.pwd, "pwd") if args.pwd is not None else None
        self.cmd.lf_t55xx_write(args.block, word, pwd, page1, dl_mode=dl)
        print(
            f" - T55xx block {args.block}{' (pg1)' if page1 else ''} <- {word.hex().upper()}"
        )


@lf_t55xx.command("wipe")
class LFT55xxWipe(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Wipe a T55xx: default config to block 0, zeros to blocks 1-7"
        )
        parser.add_argument(
            "-c",
            "--cfg",
            type=str,
            default=None,
            metavar="<hex>",
            help="Override config block 0 ( 4 hex bytes )",
        )
        parser.add_argument(
            "-p",
            "--pwd",
            type=str,
            default=None,
            metavar="<hex>",
            help="Current password, 4 hex bytes ( to auth the wipe )",
        )
        parser.add_argument(
            "--q5", action="store_true", help="Target Q5/T5555 ( config 0x6001F004 )"
        )
        parser.add_argument(
            "--extended",
            action="store_true",
            help="Also zero block 3 page 1 ( extended-mode config )",
        )
        _t55_add_dl_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        dl = _t55_dl(args)
        if args.cfg is not None:
            cfg = _t55_hex4(args.cfg, "cfg")
        else:
            cfg = bytes.fromhex("6001F004" if args.q5 else "000880E0")
        pwd = _t55_hex4(args.pwd, "pwd") if args.pwd is not None else None
        zero = b"\x00\x00\x00\x00"
        # Block 0 first, authenticated if a password was supplied. The default
        # config clears the pwd bit, so blocks 1-7 are then written open.
        self.cmd.lf_t55xx_write(0, cfg, pwd, page1=False, dl_mode=dl)
        for blk in range(1, 8):
            self.cmd.lf_t55xx_write(blk, zero, None, page1=False, dl_mode=dl)
        if args.extended:
            self.cmd.lf_t55xx_write(3, zero, None, page1=True, dl_mode=dl)
        print(
            f" - T55xx wiped ( block 0 = {cfg.hex().upper()}"
            f"{', Q5' if args.q5 else ''}{', +pg1 blk3' if args.extended else ''} )"
        )


def _t55_load_dict(path):
    """Parse a pm3-format password dictionary: one 8-hex-digit value per line,
    '#' comments and blank lines ignored."""
    out = []
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                out.append(line)
    return out


_T55_DEFAULT_DICT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "dictionaries", "t55xx_default_pwds.dic"
)


@lf_t55xx.command("bruteforce")
class LFT55xxBruteforce(ReaderRequiredUnit):
    # pm3 naming: `chk` is the dictionary attack, `bruteforce` is this sequential
    # numeric range sweep (-s/-e). Same block-7 default and -s/-e/--rN surface as
    # pm3's `lf t55xx bruteforce` (cmdlft55xx.c); "found" reuses this fork's own
    # chk heuristic (stable 32-bit decode) rather than pm3's config-block parse.
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Sequential password range search on a T55xx block. Same accept test as "
            "`chk`: a wrong password gets no response ( PWD-gated read ), so a stable "
            "32-bit block decode is proof the password was accepted.\n"
            "WARNING: may brick a non-password-protected chip — a password frame "
            "sent to a tag with no password set is interpreted as a write."
        )
        parser.add_argument("-s", "--start", type=str, default="00000000", metavar="<hex>",
                            help="search start password ( 4 hex bytes, default 00000000 )")
        parser.add_argument("-e", "--end", type=str, default="FFFFFFFF", metavar="<hex>",
                            help="search end password ( 4 hex bytes, default FFFFFFFF )")
        parser.add_argument("-b", "--block", type=int, default=7, metavar="<0-7>",
                            help="block to probe ( default 7, the config block )")
        parser.add_argument("--rf", type=int, default=None, metavar="<n>")
        parser.add_argument("--pg1", action="store_true", help="Target page 1")
        parser.add_argument(
            "--envelope",
            action="store_true",
            help="Accept by raw SAADC envelope response, not a clean 32-bit decode "
                 "( catches weak or odd-rate responses the decoder misses )",
        )
        _t55_add_dl_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        dl = _t55_dl(args)
        rf = args.rf or _T55_DETECTED["rf"] or 32
        start = int.from_bytes(_t55_hex4(args.start, "start"), "big")
        end = int.from_bytes(_t55_hex4(args.end, "end"), "big")
        if start > end:
            print(f"{CR} - start password is larger than end password.{C0}")
            return
        base = None
        if args.envelope:
            print(f"{CY} - envelope oracle: baselining silent response {C0}( {CY}RF/{rf}{C0} ){CY}...{C0}")
            base, unprotected = _t55_env_baseline(self.cmd, args.block, rf, args.pg1, dl)
            if unprotected:
                print(f"{CR} - tag answers wrong passwords too: it looks unprotected, "
                      f"so there is no password to find. Stopping.{C0}")
                return
        total = end - start + 1
        print(f"{CY} - searching [{start:08X} -> {end:08X}] {C0}( {CY}{total} candidates{C0} ){CY} "
              f"against block {args.block} {C0}( {CY}RF/{rf}{C0} ){CY}... Ctrl-C to stop.{C0}")
        curr = start
        try:
            while True:
                pwd = curr.to_bytes(4, "big")
                if args.envelope:
                    score = _t55_env_score(self.cmd, args.block, rf, pwd, args.pg1, dl, base)
                    if score >= _T55_ENV_RATIO:
                        word = _t55_read_word(self.cmd, args.block, rf, pwd, args.pg1, dl)
                        tail = f", block {args.block} = {word:08X}" if word is not None else \
                            " ( envelope response, no clean decode )"
                        print(f"{CG} - password found: {curr:08X} "
                              f"{C0}( {CG}score {score:.1f}x{tail}{C0} )")
                        return
                else:
                    bits = _t55_decode_bits(self.cmd, args.block, rf, pwd, args.pg1, modulation=0, dl=dl)
                    period, unit = _t55_stream_block(bits) if bits else (None, None)
                    if period == 32:
                        print(f"{CG} - password found: {curr:08X} {C0}( {CG}block {args.block} = {int(unit, 2):08X}{C0} )")
                        return
                if (curr - start + 1) % 256 == 0:
                    print(f"   ...{curr - start + 1}/{total} ( {curr:08X} )")
                if curr == end:
                    break
                curr += 1
        except KeyboardInterrupt:
            print(f"\n{CY} - stopped, last tried: {curr:08X}{C0}")
            return
        print(f"{CR} - bruteforce failed, last tried: {curr:08X}.{C0}")


@lf_t55xx.command("chk")
class LFT55xxChk(ReaderRequiredUnit):
    # pm3 naming: `chk` is the dictionary attack, `bruteforce` is a sequential
    # numeric range sweep (-s/-e), implemented above as LFT55xxBruteforce.
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Dictionary attack on a T55xx block. A wrong password gets no response from "
            "the tag ( PWD-gated read ), so a stable 32-bit block decode is proof the "
            "password was accepted. Default dictionary is pm3's t55xx_default_pwds.dic "
            "( 126 known cloner/default keys )."
        )
        parser.add_argument("-b", "--block", type=int, default=0, metavar="<0-7>")
        parser.add_argument("--rf", type=int, default=None, metavar="<n>")
        parser.add_argument("--pg1", action="store_true", help="Target page 1")
        parser.add_argument(
            "--dict",
            type=str,
            default=None,
            metavar="<file>",
            help="Password dictionary file ( default: built-in t55xx_default_pwds.dic )",
        )
        parser.add_argument(
            "--envelope",
            action="store_true",
            help="Accept by raw SAADC envelope response, not a clean 32-bit decode "
                 "( catches weak or odd-rate responses the decoder misses )",
        )
        parser.add_argument(
            "--rank",
            type=int,
            default=0,
            metavar="<N>",
            help="Best effort ( implies --envelope ): after the sweep, list the N "
                 "highest-scoring passwords by envelope response ( 0 = off )",
        )
        _t55_add_dl_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        dl = _t55_dl(args)
        # A wrong decode rate makes the right password unverifiable, so when the
        # rate is neither pinned nor already detected, sweep the two Manchester
        # clone rates (32 and 64) per password rather than guessing RF/32.
        if args.rf:
            rates = [args.rf]
        elif _T55_DETECTED["rf"]:
            rates = [_T55_DETECTED["rf"]]
        else:
            rates = [32, 64]
        path = args.dict or _T55_DEFAULT_DICT
        try:
            cands = _t55_load_dict(path)
        except OSError as e:
            print(f"{CR} - can't open {path}: {e}{C0}")
            return
        if args.envelope or args.rank:
            return self._exec_envelope(args, dl, rates[0], cands)
        shown = "/".join(f"RF/{r}" for r in rates)
        print(f"{CY} - trying {len(cands)} password(s) against block {args.block} {C0}( {CY}{shown}{C0} ){CY}...{C0}")
        for i, cand in enumerate(cands):
            try:
                pwd = _t55_hex4(cand, "dict entry")
            except ArgsParserError:
                continue
            for rf in rates:
                for bits in _t55_block_sources(self.cmd, args.block, rf, pwd, args.pg1, dl):
                    period, unit = _t55_stream_block(bits)
                    if period == 32:
                        print(f"{CG} - password found: {cand.upper()} at RF/{rf} "
                              f"{C0}( {CG}block {args.block} = {int(unit, 2):08X}{C0} )")
                        return
            if (i + 1) % 20 == 0:
                print(f"   ...{i + 1}/{len(cands)}")
        print(f"{CR} - no password in the dictionary unlocked block {args.block}.{C0}")

    def _exec_envelope(self, args, dl, rf, cands):
        """Envelope-scored dictionary run. Scores each password by how strongly
        the tag answered (SAADC variance over a silent baseline) rather than by a
        clean decode, so weak or odd-rate responses still register. Best effort:
        a high score is a likely password, confirmed by a clean decode when one is
        available."""
        print(f"{CY} - envelope oracle: baselining silent response {C0}( {CY}RF/{rf}{C0} ){CY}...{C0}")
        base, unprotected = _t55_env_baseline(self.cmd, args.block, rf, args.pg1, dl)
        if unprotected:
            print(f"{CR} - tag answers wrong passwords too: it looks unprotected, so "
                  f"there is no password to find. Sending password frames to an "
                  f"unprotected tag risks a bad write - stopping.{C0}")
            return
        print(f"{CY} - scoring {len(cands)} password(s) against block {args.block} "
              f"{C0}( {CY}RF/{rf}, accept >= {_T55_ENV_RATIO:.0f}x baseline{C0} ){CY}...{C0}")
        scored = []
        for i, cand in enumerate(cands):
            try:
                pwd = _t55_hex4(cand, "dict entry")
            except ArgsParserError:
                continue
            score = _t55_env_score(self.cmd, args.block, rf, pwd, args.pg1, dl, base)
            if score > 0:
                scored.append((score, cand.upper(), pwd))
            if score >= _T55_ENV_RATIO and not args.rank:
                word = _t55_read_word(self.cmd, args.block, rf, pwd, args.pg1, dl)
                tail = f", block {args.block} = {word:08X}" if word is not None else                     " ( envelope response, no clean decode )"
                print(f"{CG} - password found: {cand.upper()} at RF/{rf} "
                      f"{C0}( {CG}score {score:.1f}x{tail}{C0} )")
                return
            if (i + 1) % 20 == 0:
                print(f"   ...{i + 1}/{len(cands)}")
        scored.sort(reverse=True)
        if args.rank:
            top = scored[: args.rank]
            if not top:
                print(f"{CR} - no candidate produced a response above the noise.{C0}")
                return
            print(f"{CY} - best-effort ranking {C0}( {CY}envelope score, higher = more likely{C0} ){CY}:{C0}")
            for score, name, _ in top:
                mark = CG if score >= _T55_ENV_RATIO else CY
                print(f"   {mark}{name}  {score:6.1f}x{C0}")
            print(f"{CY} - try the top entries with `lf t55xx detect -p <pwd>`.{C0}")
            return
        print(f"{CR} - no password in the dictionary unlocked block {args.block}.{C0}")


@lf_t55xx.command("detect")
class LFT55xxDetect(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Detect a T55xx tag by reading block 0 and stride-locking its config: "
            "slides a 32-bit window over the demodulated stream and accepts the first "
            "window that repeats and parses to a valid config at the read rate. Tries "
            "Manchester ( amplitude path ), biphase ( firmware diphase ) and FSK ( host "
            "envelope demod, e.g. ioProx/HID ). PSK is not wired; streaming tags with no "
            "addressable config block ( e.g. FDX-B ) are reported as such. Sets the default "
            "RF/n for subsequent `read`."
        )
        parser.add_argument(
            "-p",
            "--pwd",
            type=str,
            default=None,
            metavar="<hex>",
            help="Password, 4 hex bytes ( if block 0 is read-protected )",
        )
        parser.add_argument(
            "-o",
            "--override",
            action="store_true",
            help="override safety check",
        )
        _t55_add_dl_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        pwd = _t55_hex4(args.pwd, "pwd") if args.pwd else None
        if pwd is not None and not args.override:
            # Matches pm3: detect can't confirm the PWD bit before reading (finding
            # the config IS its job), and a password frame on an unprotected tag
            # lands as a write. So warn and drop the password rather than send it,
            # same as upstream CmdT55xxDetect - never abort.
            print(f"{CY} - Safety check: Could not confirm PWD bit is set. Detecting "
                  f"without password...{C0}")
            print(f"{CY}   Hint: use -o to force detect with the password.{C0}")
            pwd = None
        # Like upstream CmdT55xxDetect: an explicit --rN pins one downlink mode;
        # otherwise sweep all four (fixed bit, long leading ref, leading zero,
        # 1-of-4), since a tag programmed with a non-default downlink encoding
        # never answers the addressed read at the wrong one.
        explicit_dl = any((args.r0, args.r1, args.r2, args.r3))
        dl_candidates = [_t55_dl(args)] if explicit_dl else [0, 1, 2, 3]
        # The winner is the rate+modulation whose block-0 decode is a clean 32-bit
        # word AND self-consistent: block 0 must say <that modulation> at the very
        # rate we read it at. That consistency check is what makes a hit trustworthy.
        # Manchester (8) uses the robust amplitude path; biphase (16/24) uses the
        # firmware diphase demod. FSK is host-demodulated from the SAADC envelope
        # (_t55_fsk_bits); PSK is not wired yet.
        # Page 1 trace data is streamed at the tag's own rate and modulation and is
        # not password gated, so a trace hit pins both and spares the full sweep.
        hint = None
        for rf in (64, 32):
            for modname, modcode in (("manchester", 0), ("biphase", 1)):
                try:
                    srcs = _t55_p1_sources(self.cmd, rf, modcode)
                except UnexpectedResponseError:
                    continue
                if any(_t55_trace_match(b) for b in srcs):
                    hint = (rf, modname)
                    break
            if hint:
                break
        sweep_rates = (hint[0],) if hint else (32, 64, 16, 40, 50, 100, 128, 8)
        for modname, modcode, want in (
            ("manchester", 0, (8,)),
            ("biphase", 1, (16, 24)),
            ("fsk", 2, (4, 5, 6, 7)),
        ):
            if hint and modname != hint[1]:
                continue
            for dl in dl_candidates:
                for rf in sweep_rates:
                    for bits in _t55_detect_sources(self.cmd, rf, pwd, modcode, dl):
                        res = _t55_lock_config(bits, rf, want, allow_single=(modcode == 2))
                        if not res:
                            continue
                        b0, f, inv = res
                        _T55_DETECTED["rf"] = rf
                        _T55_DETECTED["mod"] = modname
                        _T55_DETECTED["maxblock"] = f["maxblock"] or 7
                        _T55_DETECTED["pwd_set"] = f["pwd"]
                        _T55_DETECTED["pwd"] = pwd if f["pwd"] else None
                        _T55_DETECTED["dl"] = dl
                        print(f" - T55xx detected  ( block 0 = {f['block0']:08X} )")
                        print(f"     modulation : {f['mod_name']}")
                        print(f"     bit rate   : RF/{f['rf']}")
                        print(f"     downlink   : {_T55_DL_NAMES[dl]}")
                        print(f"     max block  : {f['maxblock']}")
                        print(f"     password   : {'yes' if f['pwd'] else 'no'}")
                        print(f"     seq term   : {'yes' if f['st'] else 'no'}")
                        print(f"     inverted   : {'yes' if f['inverted'] else 'no'}")
                        print(f"{CG} - read now defaults to RF/{rf} {C0}( {CG}{modname}, "
                              f"{_T55_DL_NAMES[dl]}{C0} ){CG}.{C0}")
                        return
        # Page 0 block 0 never locked onto a config word - likely PWD-gated (the
        # addressed read gets no response without the password). Page 1 isn't
        # gated by the page-0 PWD bit (same fact `p1detect` relies on), so a hit
        # there still confirms a T55xx chip even when the config is unreadable.
        if hint:
            print(f"{CG} - page 1 trace answers at RF/{hint[0]} {C0}( {CG}{hint[1]}{C0} ){CG} - "
                  f"this is a T55xx chip.{C0}")
            print(f"{CY}   Block 0 {C0}( {CY}config{C0} ){CY} gave no response - likely PWD-gated. "
                  f"Try `lf t55xx detect -p <hex> -o`, or `lf t55xx chk` if the "
                  f"password is unknown.{C0}")
            return
        for dl in dl_candidates:
            for rf in (32, 64, 16, 40, 50, 100, 128, 8):
                for modname, modcode in (("manchester", 0), ("biphase", 1)):
                    try:
                        srcs = _t55_p1_sources(self.cmd, rf, modcode, dl)
                    except UnexpectedResponseError:
                        continue
                    for bits in srcs:
                        period, unit = _t55_stream_block(bits)
                        if period == 32 or _t55_trace_match(bits):
                            print(f"{CG} - page 1 answers at RF/{rf} {C0}( {CG}{modname}, "
                                  f"{_T55_DL_NAMES[dl]}{C0} ){CG} - this is a T55xx chip.{C0}")
                            print(f"{CY}   Block 0 {C0}( {CY}config{C0} ){CY} gave no response - likely "
                                  f"PWD-gated. Try `lf t55xx detect -p <hex> -o`, or "
                                  f"`lf t55xx chk` if the password is unknown.{C0}")
                            return
        print(f"{CR} - detect failed: no repeating 32-bit config block found, and "
              f"page 1 is silent too.{C0}")
        print(
            f"{CY}   Likely a streaming tag with no addressable config block {C0}( {CY}e.g. FDX-B — "
            f"use `lf fdxb`{C0} ){CY}, or PSK {C0}( {CY}not wired into t55xx read{C0} ){CY}, or a rate not tried. "
            f"`lf t55xx read -b 0 --adc` shows the raw envelope.{C0}"
        )


def _t55_read_word(cmd, block, rf, pwd, page1, dl):
    """Read a T55xx block and return its 32-bit value, or None if the stream
    never settles to a clean 32-bit period. Same accept test as chk/bruteforce,
    reused by protect/recoverpw/p1detect below."""
    bits = _t55_decode_bits(cmd, block, rf, pwd, page1, modulation=0, dl=dl)
    period, unit = _t55_stream_block(bits) if bits else (None, None)
    return int(unit, 2) if period == 32 else None


@lf_t55xx.command("config")
class LFT55xxConfig(BaseCLIUnit):
    # pm3's `lf t55xx config` is a big surface (FSK/PSK/NRZ demod selection,
    # offset, q5/st toggles) because it feeds pm3's raw-sample demod chain.
    # This fork has no raw-sample demod (Manchester/biphase only, see the
    # phreakbyte-vs-pm3 gap list), so there's nothing to port for most of
    # that. What IS portable: the same implicit-default pattern pm3 uses —
    # `detect` already fills _T55_DETECTED and every other t55xx command
    # falls back to it when --rf/--r0../-p are omitted. This just makes that
    # state visible and directly settable, instead of only through `detect`.
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "View or set the default rf/downlink/password used by other t55xx "
            "commands when their own flags are omitted ( normally filled by `detect` )."
        )
        parser.add_argument("--rf", type=int, default=None, metavar="<n>",
                            help="default bitrate divisor RF/n")
        parser.add_argument("-p", "--pwd", type=str, default=None, metavar="<hex>",
                            help="default password, 4 hex bytes")
        parser.add_argument("--maxblock", type=int, default=None, metavar="<0-7>")
        _t55_add_dl_args(parser)
        parser.add_argument("--clear", action="store_true", help="reset to defaults")
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.clear:
            _T55_DETECTED.update({"rf": None, "mod": "manchester", "maxblock": 7,
                                  "pwd_set": False, "pwd": None, "dl": 0})
            print(f"{CY} - t55xx defaults cleared.{C0}")
            return
        if args.rf is not None:
            _T55_DETECTED["rf"] = args.rf
        if args.pwd is not None:
            _T55_DETECTED["pwd"] = _t55_hex4(args.pwd, "pwd")
            _T55_DETECTED["pwd_set"] = True
        if args.maxblock is not None:
            _T55_DETECTED["maxblock"] = args.maxblock
        if sum((args.r0, args.r1, args.r2, args.r3)) > 1:
            raise ArgsParserError("Error multiple downlink encoding")
        if args.r0:
            _T55_DETECTED["dl"] = 0
        elif args.r1:
            _T55_DETECTED["dl"] = 1
        elif args.r2:
            _T55_DETECTED["dl"] = 2
        elif args.r3:
            _T55_DETECTED["dl"] = 3
        d = _T55_DETECTED
        lw = 10   # longest label: "modulation"
        lines = [
            f"{'rf':<{lw}} {d['rf'] if d['rf'] is not None else '(unset, read defaults to 32)'}",
            f"{'modulation':<{lw}} {d['mod']}",
            f"{'max block':<{lw}} {d['maxblock']}",
            f"{'password':<{lw}} {d['pwd'].hex().upper() if d['pwd'] else '(none)'}"
            f" ( set: {'yes' if d['pwd_set'] else 'no'} )",
            f"{'downlink':<{lw}} {_T55_DL_NAMES[d['dl']]}",
        ]
        for line in _box("T55xx Config", lines, color=CY, min_width=34):
            print(line)


@lf_t55xx.command("p1detect")
class LFT55xxP1Detect(ReaderRequiredUnit):
    # Simplified vs pm3's tryDetectP1(): pm3 runs FSK/ASK/NRZ/PSK clock
    # detection and demod before checking the ISO11784/85 trace preamble.
    # This fork's t55xx read path only has Manchester and biphase demod (no
    # FSK/PSK/NRZ - same gap as `detect` above), so this is a presence probe,
    # not a preamble match: page 1 answering with ANY clean, stable 32-bit
    # period is good evidence of a populated page 1 (animal-tag trace data,
    # most commonly), but unlike pm3 it is not confirmed as that trace format.
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Probe for data on T55xx page 1 ( the ISO11784/85 animal-tag trace block "
            "on many T5577s ). Presence only, via Manchester/biphase - this fork has "
            "no FSK/PSK/NRZ demod, so pm3's trace-preamble match isn't ported; a hit "
            "here means page 1 answers cleanly, not that it decodes as ISO11784/85."
        )
        _t55_add_dl_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        dl = _t55_dl(args)
        rates = []
        for r in (_T55_DETECTED["rf"], 64, 32):
            if r and r not in rates:
                rates.append(r)
        seen = None
        for rf in rates:
            for modname, modcode in (("manchester", 0), ("biphase", 1)):
                for bits in _t55_p1_sources(self.cmd, rf, modcode, dl):
                    if _t55_trace_match(bits):
                        print(f"{CG} - page 1 trace preamble found {C0}( {CG}RF/{rf}, {modname}{C0} ){CG}.{C0}")
                        return
                    period, unit = _t55_stream_block(bits)
                    if period == 32 and seen is None:
                        seen = (rf, modname, unit)
        if seen:
            rf, modname, unit = seen
            print(f"{CG} - page 1 data found {C0}( {CG}RF/{rf}, {modname}, block 1 = {int(unit, 2):08X}{C0} ){CG}.{C0}")
            print(f"{CY}   Not confirmed as ISO11784/85 trace {C0}( {CY}no preamble match{C0} ){CY}.{C0}")
            return
        print(f"{CR} - no page 1 data found {C0}( {CR}tried manchester/biphase{C0} ){CR}.{C0}")


@lf_t55xx.command("protect")
class LFT55xxProtect(ReaderRequiredUnit):
    # Matches pm3's t55xxProtect(): read block 0, set the PWD bit, write the
    # new password to block 7, verify, write the modified block 0, verify
    # again. Same step order and same "use the new password going forward
    # once the pwd bit was already set" logic (cmdlft55xx.c).
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Set the password-protect bit on a T55xx and write a new password.\n"
            f"{CR}WARNING{C0}: locks the tag - a wrong current password or a failed "
            "write here can leave it needing the new password to do anything else."
        )
        parser.epilog = (
            "examples:\n"
            "  lf t55xx protect -n 01020304\n"
            "  lf t55xx protect -p 11223344 -n 00000000"
        )
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
        parser.add_argument("-p", "--pwd", type=str, default=None, metavar="<hex>",
                            help="current password, 4 hex bytes ( omit if not yet protected )")
        parser.add_argument("-n", "--new", type=str, required=True, metavar="<hex>",
                            help="new password, 4 hex bytes")
        _t55_add_dl_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        dl = _t55_dl(args)
        rf = _T55_DETECTED["rf"] or 32
        cur_pwd = _t55_hex4(args.pwd, "pwd") if args.pwd is not None else None
        new_pwd = _t55_hex4(args.new, "new")

        print(f"{CY} - reading current config {C0}( {CY}block 0{C0} ){CY}...{C0}")
        block0 = _t55_read_word(self.cmd, 0, rf, cur_pwd, False, dl)
        if block0 is None:
            print(f"{CR} - failed to read block 0. Wrong password, or run `lf t55xx detect` first.{C0}")
            return

        pwd_already_set = bool((block0 >> 4) & 1)
        if pwd_already_set and cur_pwd is None:
            print(f"{CR} - PWD bit is already set but no -p was given; can't authenticate the write.{C0}")
            return
        use_pwd = pwd_already_set or cur_pwd is not None
        block0 |= 1 << 4  # set PWD bit

        print(f"{CY} - writing new password to block 7...{C0}")
        self.cmd.lf_t55xx_write(7, new_pwd, cur_pwd if use_pwd else None, False, dl_mode=dl)
        check_pwd = new_pwd if pwd_already_set else cur_pwd
        if _t55_read_word(self.cmd, 7, rf, check_pwd, False, dl) != int.from_bytes(new_pwd, "big"):
            print(f"{CR} - failed to validate the new password write. Aborting before touching block 0.{C0}")
            return
        print(f"{CG} - validated new password.{C0}")

        curr_pwd = new_pwd if pwd_already_set else cur_pwd
        print(f"{CY} - writing modified config block {C0}( {CY}PWD bit set, {block0:08X}{C0} ){CY}...{C0}")
        self.cmd.lf_t55xx_write(0, block0.to_bytes(4, "big"), curr_pwd, False, dl_mode=dl)
        if _t55_read_word(self.cmd, 0, rf, new_pwd, False, dl) != block0:
            print(f"{CR} - failed to validate config write. Tag may be left in an inconsistent state - "
                  f"try reading block 0 and block 7 with the new password by hand.{C0}")
            return
        print(f"{CG} - success: tag is protected, new password {new_pwd.hex().upper()}.{C0}")


@lf_t55xx.command("recoverpw")
class LFT55xxRecoverPW(ReaderRequiredUnit):
    # Matches pm3's CmdT55xxRecoverPW: assumes the password got mangled during
    # a bad write (e.g. power loss mid-write) and tries to recover it from a
    # known/expected password via single-bit flips, then low-bit-anchored and
    # high-bit-anchored partial masks (same three passes, same order, same
    # dedup-by-previous-candidate logic, as cmdlft55xx.c).
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Recover a mangled T55xx password ( e.g. from a write interrupted mid-EEPROM-"
            "program ) by probing bit-flips and bit-masked variants of a known/expected "
            "password, same three passes pm3 uses.\n"
            f"{CR}WARNING{C0}: like pm3's version, this sends password-gated frames "
            "repeatedly and may brick a non-password-protected chip."
        )
        parser.add_argument("-p", "--pwd", type=str, default="51243648", metavar="<hex>",
                            help="expected/original password ( 4 hex bytes, default 51243648 - "
                                 "pm3's own default )")
        parser.add_argument("-b", "--block", type=int, default=7, metavar="<0-7>",
                            help="block to probe ( default 7, the config block )")
        _t55_add_dl_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        dl = _t55_dl(args)
        rf = _T55_DETECTED["rf"] or 32
        orig = int.from_bytes(_t55_hex4(args.pwd, "pwd"), "big")

        def try_one(cand):
            pwd = cand.to_bytes(4, "big")
            return _t55_read_word(self.cmd, args.block, rf, pwd, False, dl) is not None

        print(f"{CY} - pass 1/3: single-bit flips of {orig:08X}...{C0}")
        for bit in range(32):
            cand = orig ^ (1 << bit)
            if try_one(cand):
                print(f"{CG} - password found: {cand:08X}{C0}")
                return

        print(f"{CY} - pass 2/3: low-bit-anchored partial password...{C0}")
        prev = None
        mask = 0
        for bit in range(32):
            mask |= 1 << bit
            cand = orig & mask
            if cand == prev:
                continue
            prev = cand
            if try_one(cand):
                print(f"{CG} - password found: {cand:08X}{C0}")
                return

        print(f"{CY} - pass 3/3: high-bit-anchored partial password...{C0}")
        prev = None
        mask = 0xFFFFFFFF
        for bit in range(32):
            mask &= ~(1 << bit)
            cand = orig & mask
            if cand == prev:
                continue
            prev = cand
            if try_one(cand):
                print(f"{CG} - password found: {cand:08X}{C0}")
                return

        print(f"{CR} - recover password failed.{C0}")


@lf_t55xx.command("read")
class LFT55xxRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Read a T55xx block ( Manchester ) and dump the demodulated bitstream"
        )
        parser.add_argument("-b", "--block", type=int, required=True, metavar="<0-7>")
        parser.add_argument(
            "--rf",
            type=int,
            default=None,
            metavar="<n>",
            help="Bitrate divisor RF/n ( default: from `detect`, else 32; em410x uses 64 )",
        )
        parser.add_argument(
            "-p",
            "--pwd",
            type=str,
            default=None,
            metavar="<hex>",
            help="Password, 4 hex bytes",
        )
        parser.add_argument("--pg1", action="store_true", help="Target page 1")
        parser.add_argument(
            "--expect",
            type=str,
            default=None,
            metavar="<hex>",
            help="Verify: report whether this 32-bit word ( 4 hex bytes ) is present",
        )
        parser.add_argument(
            "--raw",
            action="store_true",
            help="Diagnostic: dump raw edge intervals ( carrier cycles ) instead of decoding",
        )
        parser.add_argument(
            "--adc",
            action="store_true",
            help="Diagnostic: dump raw SAADC envelope amplitude ( robust for dense data )",
        )
        parser.add_argument(
            "--regread",
            action="store_true",
            help="Diagnostic: skip the addressed downlink, capture the regular-read stream",
        )
        parser.add_argument(
            "--mod",
            choices=("auto", "manchester", "biphase", "fsk"),
            default="auto",
            help="Demod: manchester ( SAADC amplitude, robust ), biphase "
            "( firmware diphase_feed ), or fsk ( host envelope demod, ioProx/HID ). "
            "auto = whatever `detect` found ( else manchester ).",
        )
        parser.add_argument(
            "-o",
            "--override",
            action="store_true",
            help="override safety check",
        )
        _t55_add_dl_args(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        dl = _t55_dl(args)
        if args.rf is None:
            args.rf = _T55_DETECTED["rf"] or 32
        pwd = _t55_hex4(args.pwd, "pwd") if args.pwd else None
        downlink = not args.regread
        mode = "regular-read" if args.regread else "addressed"
        modname = _T55_DETECTED["mod"] if args.mod == "auto" else args.mod
        modulation = 1 if modname == "biphase" else 0

        if pwd is not None and downlink:
            if args.override:
                print(" - Safety check overridden - proceeding despite risk")
            else:
                use = _t55_pwd_safety(self.cmd, args.rf, pwd, modulation, dl)
                if use is None:
                    return
                if not use:
                    pwd = None

        # --raw: edge-interval diagnostic (fragile on dense data; see --adc).
        if args.raw:
            n, items = self.cmd.lf_t55xx_read(
                args.block, args.rf, pwd, args.pg1, raw=True, downlink=downlink,
                dl_mode=dl,
            )
            if n == 0:
                print(f"{CR} - no response {C0}( {CR}{mode}; try --adc to see the envelope{C0} )")
                return
            print(f" - {n} edge intervals ( {mode} ):")
            for i in range(0, n, 20):
                print("   " + " ".join(f"{v:3d}" for v in items[i : i + 20]))
            nz = [v for v in items if v]
            if nz:
                hi = {}
                for v in nz:
                    hi[v] = hi.get(v, 0) + 1
                top = sorted(hi.items(), key=lambda kv: -kv[1])[:6]
                print("   most common: " + ", ".join(f"{v}({c})" for v, c in top))
                print(
                    f"   min={min(nz)} max={max(nz)}  ( expect clusters near {args.rf}, "
                    f"{args.rf * 3 // 2}, {args.rf * 2} for RF/{args.rf} Manchester )"
                )
            return

        # Optional --adc: amplitude-envelope diagnostic dump. The block value comes
        # from the firmware edge demod below, with this capture as the fallback.
        adc_samples = None
        if args.adc:
            n, samples = self.cmd.lf_t55xx_read(
                args.block, args.rf, pwd, args.pg1, adc=True, downlink=downlink,
                dl_mode=dl,
            )
            if n:
                adc_samples = samples
                mean = sum(samples) / n
                print(
                    f" - {n} amplitude samples ( {mode} ), mean={mean:.1f} "
                    f"min={min(samples)} max={max(samples)}:"
                )
                for i in range(0, n, 32):
                    print("   " + " ".join(f"{v:3d}" for v in samples[i : i + 32]))
                trace = "".join("1" if v >= mean else "0" for v in samples)
                print(" - threshold@mean:")
                for i in range(0, len(trace), 64):
                    print("   " + trace[i : i + 64])

        # FSK (ioProx/HID): no firmware edge demod — host-demodulate the SAADC
        # envelope. At RF/64 the capture is one word with no repeat, so block 0 is
        # rotation-aligned to its config; other blocks come back rotation-unresolved.
        if modname == "fsk":
            if adc_samples is None:
                an, adc_samples = self.cmd.lf_t55xx_read(
                    args.block, args.rf, pwd, args.pg1, adc=True, downlink=downlink,
                    dl_mode=dl,
                )
            if not adc_samples:
                print(f"{CR} - no response {C0}( {CR}{mode}; check --rf / --mod{C0} )")
                return
            fval, fnote, fbits = _t55_fsk_frame(adc_samples, args.rf, args.block)
            want = (
                int.from_bytes(_t55_hex4(args.expect, "expect"), "big")
                if args.expect is not None else None
            )
            if fval is None:
                print(f"{CY} - no FSK block {C0}( {CY}{len(fbits)} bits demodulated @ "
                      f"RF/{args.rf}, {mode}{C0} ){CY}:{C0}")
                for i in range(0, len(fbits), 64):
                    print(f"   {fbits[i:i + 64]}")
                return
            print(f" - block {args.block} @ RF/{args.rf} ( {mode}, fsk ): {fval:08X}  "
                  f"[{fnote}]")
            if want is not None:
                ok = _t55_expect_match(fbits, want) or _t55_expect_partial(fbits, want)
                if ok:
                    print(f"{CG} - verify OK: {args.expect.upper()} present "
                          f"{C0}( {CG}some rotation/polarity{C0} )")
                else:
                    print(f"{CR} - verify MISMATCH: {args.expect.upper()} not in "
                          f"stream{C0}")
            return

        # Block value via the firmware demod (edge path — the proven decoder detect
        # uses; Manchester or biphase per --mod).
        n, items = self.cmd.lf_t55xx_read(
            args.block, args.rf, pwd, args.pg1, modulation=modulation,
            downlink=downlink, dl_mode=dl,
        )
        if not items and modulation == 1:
            print(f"{CR} - no response {C0}( {CR}{mode}; check --rf / --mod{C0} )")
            return
        bits = "".join("1" if b else "0" for b in items)
        label = "biphase" if modulation == 1 else "manchester"
        val, note = _t55_frame_block(bits) if bits else (None, None)

        # The comparator drops short pulses at RF/32, so fall back to the amplitude
        # capture when the edge decode is not one clean 32-bit block.
        want = (
            int.from_bytes(_t55_hex4(args.expect, "expect"), "big")
            if args.expect is not None
            else None
        )
        edge_ok = val is not None and note == "32-bit block"
        if edge_ok and want is not None:
            edge_ok = _t55_expect_match(bits, want)
        if not edge_ok and modulation == 0:
            if adc_samples is None:
                an, adc_samples = self.cmd.lf_t55xx_read(
                    args.block, args.rf, pwd, args.pg1, adc=True, downlink=downlink,
                    dl_mode=dl,
                )
            abits = _t55_amplitude_bits(adc_samples, args.rf) if adc_samples else ""
            aval, anote = _t55_frame_partial(abits)
            if aval is not None:
                print(
                    f" - block {args.block} @ RF/{args.rf} ( {mode}, {label} ): "
                    f"{aval:08X}  [{anote}; may be inverted/rotated, use --expect "
                    f"to test a value]"
                )
                if want is not None:
                    if _t55_expect_partial(abits, want):
                        print(
                            f"{CG} - verify OK: {args.expect.upper()} present "
                            f"{C0}( {CG}some rotation/polarity{C0} )"
                        )
                    else:
                        print(
                            f"{CR} - verify MISMATCH: {args.expect.upper()} not in "
                            f"stream{C0}"
                        )
                return
        if not bits:
            print(f"{CR} - no response {C0}( {CR}{mode}; check --rf / --mod{C0} )")
            return
        if val is None:
            print(
                f"{CY} - no stable block {C0}( {CY}{len(bits)} bits demodulated @ RF/{args.rf}, "
                f"{mode}, {label}{C0} ){CY}:{C0}"
            )
            for i in range(0, len(bits), 64):
                print(f"   {bits[i:i + 64]}")
            return
        print(
            f" - block {args.block} @ RF/{args.rf} ( {mode}, {label} ): {val:08X}  "
            f"[{note}; may be inverted/rotated — use --expect to test a value]"
        )
        if args.expect is not None:
            want = int.from_bytes(_t55_hex4(args.expect, "expect"), "big")
            if _t55_expect_match(bits, want):
                print(
                    f"{CG} - verify OK: {args.expect.upper()} present "
                    f"{C0}( {CG}some rotation/polarity{C0} )"
                )
            else:
                print(
                    f"{CR} - verify MISMATCH: {args.expect.upper()} not in stream{C0}"
                )


_T55_DL_NAMES = ("fixed bit length", "long leading reference", "leading zero",
                 "1 of 4 coding")


def _t55_save_path(fn, ext):
    """PM3 naming: keep a matching extension, swap any other, never overwrite
    (-001, -002, ...)."""
    import os

    root, old = os.path.splitext(os.path.expanduser(fn))
    if old.lower() == ext:
        ext = old
    path = root + ext
    n = 1
    while os.path.exists(path):
        path = f"{root}-{n:03d}{ext}"
        n += 1
    return path


def _t55_save_dump(fn, words):
    """Write 12 blocks (page0 0-7, page1 0-3) as PM3-compatible .bin and
    t55x7 .json; returns (bin_path, json_path)."""
    import json

    raw = b"".join(w.to_bytes(4, "big") for w in words)
    bin_path = _t55_save_path(fn, ".bin")
    with open(bin_path, "wb") as f:
        f.write(raw)
    doc = {
        "Created": "proxmark3",
        "FileType": "t55x7",
        "Card": {"ConfigBlock": f"{words[0]:08X}"},
        "blocks": {str(i): f"{w:08X}" for i, w in enumerate(words)},
    }
    json_path = _t55_save_path(fn, ".json")
    with open(json_path, "w") as f:
        f.write(json.dumps(doc, indent=2))
    return bin_path, json_path


@lf_t55xx.command("dump")
class LFT55xxDump(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Dump a T55xx card: page 0 blocks 0-7 and page 1 blocks 0-3. "
            "Saves .bin and .json ( PM3 format ) when page 0 reads completely. "
            "Run `lf t55xx detect` first, or pass --rf/--mod."
        )
        parser.epilog = (
            "examples:\n"
            "  lf t55xx dump\n"
            "  lf t55xx dump -p aabbccdd --override\n"
            "  lf t55xx dump -f my_lf_dump"
        )
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
        parser.add_argument("-f", "--file", type=str, default=None, metavar="<fn>",
                            help="filename ( default is generated on blk 0 )")
        parser.add_argument("-o", "--override", action="store_true",
                            help="override, force pwd read despite danger to card")
        parser.add_argument("-p", "--pwd", type=str, default=None, metavar="<hex>",
                            help="password ( 4 hex bytes )")
        parser.add_argument("--ns", action="store_true", help="no save to file")
        _t55_add_dl_args(parser)
        parser.add_argument("--rf", type=int, default=None, metavar="<n>",
                            help="Bitrate divisor RF/n ( default: from `detect` )")
        parser.add_argument("--mod", choices=("auto", "manchester", "biphase"),
                            default="auto",
                            help="Demod ( default: from `detect` )")
        parser.add_argument("--blk0", type=int, default=0, metavar="<n>",
                            help="First block of page 0 to dump ( default 0; partial dumps are not saved )")
        parser.add_argument("--maxblock", type=int, default=7, metavar="<n>",
                            help="Last block of page 0 to dump ( default 7; partial dumps are not saved )")
        parser.add_argument("--no-page1", action="store_true",
                            help="Skip page 1 ( partial dumps are not saved )")
        return parser

    def _read_word(self, blk, rf, pwd, modulation, page1, dl):
        n, items = self.cmd.lf_t55xx_read(
            blk, rf, pwd, page1, modulation=modulation, downlink=True, dl_mode=dl
        )
        if not items:
            return None, "( no response )"
        val, _note = _t55_frame_block("".join("1" if b else "0" for b in items))
        if val is None:
            return None, "( no stable block )"
        return val, None

    def on_exec(self, args: argparse.Namespace):
        dl = _t55_dl(args)
        rf = args.rf if args.rf is not None else (_T55_DETECTED["rf"] or 32)
        modname = _T55_DETECTED["mod"] if args.mod == "auto" else args.mod
        modulation = 1 if modname == "biphase" else 0
        if not (0 <= args.blk0 <= args.maxblock <= 7):
            raise ArgsParserError("need 0 <= --blk0 <= --maxblock <= 7")
        pwd = _t55_hex4(args.pwd, "pwd") if args.pwd else None

        if args.rf is None and _T55_DETECTED["rf"] is None:
            print(f"{CY} - no `detect` run yet; defaulting to RF/32 manchester. "
                  f"Run `lf t55xx detect` first for a reliable dump, or pass --rf/--mod.{C0}")

        if pwd is not None:
            if args.override:
                print(" - Safety check overridden - proceeding despite risk")
            else:
                use = _t55_pwd_safety(self.cmd, rf, pwd, modulation, dl)
                if use is None:
                    return
                if not use:
                    pwd = None

        print()
        print(f"{CY} T55xx tag memory -- RF/{rf} {C0}( {CY}{modname}, "
              f"downlink: {_T55_DL_NAMES[dl]}{C0} )")

        words = [0] * 12
        success = True
        print()
        print(" Page 0")
        print(" blk | hex data | binary                           | ascii")
        print(" ----+----------+----------------------------------+-------")
        for blk in range(args.blk0, args.maxblock + 1):
            val, err = self._read_word(blk, rf, pwd, modulation, False, dl)
            if val is None:
                print(f"  {blk:02d} | -------- | {'-' * 32} | {err}")
                success = False
            else:
                words[blk] = val
                print(self._row(blk, val))
        if (args.blk0, args.maxblock) != (0, 7):
            success = False

        if not args.no_page1:
            print()
            print(" Page 1")
            print(" blk | hex data | binary                           | ascii")
            print(" ----+----------+----------------------------------+-------")
            for blk in range(4):
                val, err = self._read_word(blk, rf, pwd, modulation, True, dl)
                if val is None:
                    print(f"  {blk:02d} | -------- | {'-' * 32} | {err}")
                else:
                    words[8 + blk] = val
                    print(self._row(blk, val))
        else:
            success = False

        if args.ns:
            print(" - Called with no save option")
            print()
            return
        if not success:
            print(f"{CY} - Dump incomplete {C0}( {CY}page 0 blocks 0-7 and page 1 must be "
                  f"read{C0} ){CY}; not saved.{C0}")
            print()
            return

        # A block is a repeating 32-bit stream and the demod can return it rotated
        # or inverted. Block 0 must parse as a config at this rate, else the
        # framing is suspect and the file would not restore correctly.
        f0 = _t55_parse_block0(words[0])
        if f0["extend"] or (f0["rf"] != rf) or (f0["modulation"] not in (
                (16, 24) if modulation == 1 else (8,))):
            print(f"{CY} - Block 0 {words[0]:08X} is not a valid config at "
                  f"RF/{rf}; framing is unreliable, not saved.{C0}")
            print()
            return

        # Block 7 is the one block whose true value we know when a password was
        # used. If it differs, the other blocks are rotated too: refuse to save.
        if f0["pwd"] and pwd is not None and words[7].to_bytes(4, "big") != bytes(pwd):
            print(f"{CR} - Block 7 read as {words[7]:08X} but the password used was "
                  f"{bytes(pwd).hex().upper()}: block alignment is wrong, not saved. A file saved "
                  f"now would not restore correctly.{C0}")
            print()
            return

        fn = args.file
        if not fn:
            fn = "lf-t55xx"
            for i in range(1, 8):
                if words[i] not in (0, 0xFFFFFFFF):
                    fn += f"-{words[i]:08X}"
                else:
                    break
            fn += "-dump"
        try:
            bin_path, json_path = _t55_save_dump(fn, words)
        except OSError as e:
            print(f"{CR} - can't save the file: {e}{C0}")
            return
        print(f"{CG} - Saved 48 bytes to binary file `{bin_path}`{C0}")
        print(f"{CG} - Saved to json file `{json_path}`{C0}")
        print()

    @staticmethod
    def _row(blk, val):
        data = val.to_bytes(4, "big")
        ascii_repr = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        return f"  {blk:02d} | {val:08X} | {val:032b} | {ascii_repr}"


def _t55_load_dump(fn):
    """Load a 12-block T55xx dump (.bin/.eml/.json) -> list of 12 ints."""
    import json
    import os

    path = os.path.expanduser(fn)
    if not os.path.exists(path):
        for ext in (".json", ".bin", ".eml"):
            if os.path.exists(path + ext):
                path += ext
                break
        else:
            raise ArgsParserError(f"file not found: {fn}")
    ext = os.path.splitext(path)[1].lower()
    try:
        if ext == ".json":
            with open(path) as f:
                doc = json.load(f)
            if doc.get("FileType") not in (None, "t55x7"):
                raise ArgsParserError(f"not a t55x7 json file: {doc.get('FileType')}")
            blocks = doc.get("blocks", {})
            raw = b"".join(bytes.fromhex(blocks[str(i)]) for i in range(len(blocks)))
        elif ext == ".eml":
            with open(path) as f:
                lines = [ln.strip() for ln in f if ln.strip()]
            raw = b"".join(bytes.fromhex(ln) for ln in lines)
        else:
            with open(path, "rb") as f:
                raw = f.read()
    except (OSError, ValueError, KeyError) as e:
        raise ArgsParserError(f"can't read dump file: {e}")
    if len(raw) != 48:
        raise ArgsParserError(
            f"wrong length of dump file. Expected 48 bytes, got {len(raw)}"
        )
    return [int.from_bytes(raw[i : i + 4], "big") for i in range(0, 48, 4)]


@lf_t55xx.command("view")
class LFT55xxView(BaseCLIUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Print a T55xx dump file ( bin/eml/json )"
        parser.add_argument("-f", "--file", type=str, required=True, metavar="<fn>",
                            help="Specify a filename for dump file")
        return parser

    def on_exec(self, args: argparse.Namespace):
        words = _t55_load_dump(args.file)
        for title, rng in (("Page 0", range(0, 8)), ("Page 1", range(8, 12))):
            print()
            print(f"       {CY}{title}{C0}")
            print("----+----------+-------")
            print("blk | hex data | ascii")
            print("----+----------+-------")
            for i in rng:
                data = words[i].to_bytes(4, "big")
                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
                print(f" {i if i < 8 else i - 8:02d} | {words[i]:08X} | {asc}")
        print()


@lf_t55xx.command("restore")
class LFT55xxRestore(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Restore T55xx card page 0/1 blocks from a ( bin/eml/json ) dump file"
        )
        parser.epilog = "example:\n  lf t55xx restore -f lf-t55xx-00148040-dump.bin"
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
        parser.add_argument("-f", "--file", type=str, required=True, metavar="<fn>",
                            help="Specify a filename for dump file")
        parser.add_argument("-p", "--pwd", type=str, default=None, metavar="<hex>",
                            help="password if target card has password set ( 4 hex bytes )")
        return parser

    def on_exec(self, args: argparse.Namespace):
        words = _t55_load_dump(args.file)
        pwd = _t55_hex4(args.pwd, "pwd") if args.pwd else None
        dl = _T55_DETECTED["dl"]

        # Order as PM3: page 0 blk 1-7, page 1 blk 1-3, then block 0 last.
        # Block 0 uses the downlink mode stored in page 1 block 3 (extended mode).
        b30 = words[11]
        blk0_dl = (b30 >> 10) & 3 if (b30 >> 28) in (6, 9) else 0

        def wr(blk, word, page1, mode):
            self.cmd.lf_t55xx_write(blk, word.to_bytes(4, "big"), pwd, page1, dl_mode=mode)
            print(f" - T55xx block {blk}{' (pg1)' if page1 else ''} <- {word:08X}")

        for blk in range(1, 8):
            wr(blk, words[blk], False, dl)
        # Block 7 is the password; use the restored one from here on.
        if pwd is not None:
            pwd = words[7].to_bytes(4, "big")
        for blk in range(1, 4):
            wr(blk, words[8 + blk], True, dl)
        if words[0] != 0:
            wr(0, words[0], False, blk0_dl)
        else:
            print(f"{CY} - Warning: the dump file contains an all zero config block.{C0}")
            print(" - Hint: Make sure you dumped the card correctly")
        print(" - Done!")


_T55_BITRATE_STR = {0: "RF/8", 1: "RF/16", 2: "RF/32", 3: "RF/40", 4: "RF/50",
                    5: "RF/64", 6: "RF/100", 7: "RF/128"}
_T55_MOD_STR = {
    0: "DIRECT ( ASK/NRZ )",
    1: "PSK 1 phase change when input changes",
    2: "PSK 2 phase change on bitclk if input high",
    3: "PSK 3 phase change on rising edge of input",
    4: "FSK 1 RF/8  RF/5",
    5: "FSK 2 RF/8  RF/10",
    6: "FSK 1a RF/5  RF/8",
    7: "FSK 2a RF/10  RF/8",
    8: "Manchester",
    16: "Biphase",
}
_T55_Q5_MOD_STR = {0: "Manchester", 1: "PSK 1 phase change when input changes",
                    2: "PSK 2 phase change on bitclk if input high",
                    3: "PSK 3 phase change on rising edge of input",
                    4: "FSK 1a RF/5  RF/8", 5: "FSK 2a RF/10  RF/8",
                    6: "Biphase", 7: "NRZ / Direct"}


def _t55_yn(v, warn=False):
    if not v:
        return "No"
    return f"{CY}Yes - Warning{C0}" if warn else f"{CG}Yes{C0}"


def _t55_psk_cf(v, q5):
    names = {0: "RF/2", 1: "RF/4", 2: "RF/8"}
    if v == 3 and q5:
        return "3 - RF/8"
    return f"{v} - {names[v]}" if v in names else f"{v} - ( {CR}Unknown{C0} )"


def _t55_print_info(b0, q5):
    """Block 0 field dump, bit layout and wording as PM3 `lf t55xx info`."""
    print()
    if q5:
        header = (b0 >> 20) & 0xFFF
        dbr = (b0 >> 12) & 0x3F
        print(f" --- {CY}Q5 Configuration & Information{C0} ------------")
        print(f" Header                    : 0x{header:03X}"
              f"{'' if header == 0x600 else CR + ' - Warning' + C0}")
        print(f" Page select               : {(b0 >> 19) & 1}")
        print(f" Fast Write                : {_t55_yn((b0 >> 18) & 1)}")
        print(f" Data bit rate             : {dbr} - RF/{dbr * 2 + 2}")
        print(f" AOR - Answer on Request   : {_t55_yn((b0 >> 11) & 1)}")
        print(f" Password mode             : {_t55_yn((b0 >> 10) & 1)}")
        print(f" PSK clock frequency       : {_t55_psk_cf((b0 >> 8) & 3, True)}")
        print(f" Inverse data              : {_t55_yn((b0 >> 7) & 1)}")
        dm = (b0 >> 4) & 7
        print(f" Modulation                : {dm} - {_T55_Q5_MOD_STR[dm]}")
        print(f" Max block                 : {(b0 >> 1) & 7}")
        print(f" Sequence Terminator       : {_t55_yn(b0 & 1)}")
    else:
        ext = (b0 >> 17) & 1
        safer = (b0 >> 28) & 0xF
        safer_s = (f"{safer} - {CY}passwd{C0}" if safer == 6 else
                   f"{safer} - {CY}testmode{C0}" if safer == 9 else str(safer))
        if ext:
            resv, dbr = (b0 >> 24) & 0xF, (b0 >> 18) & 0x3F
            rate = f"{dbr} - RF/{(dbr & 0x3F) * 2 + 2}"
        else:
            resv, dbr = (b0 >> 21) & 0x7F, (b0 >> 18) & 7
            rate = f"{dbr} - {CG}{_T55_BITRATE_STR[dbr]}{C0}"
        dm = (b0 >> 12) & 0x1F
        if dm == 24:
            mod = "24 - " + ("Biphase a - AKA Conditional Dephase Encoding(CDP)"
                             if ext else f"{CY}Reserved{C0}")
        else:
            mod = f"{dm} - {_T55_MOD_STR[dm]}" if dm in _T55_MOD_STR else \
                f"0x{dm:02X} ( {CR}Unknown{C0} )"
        otp = (b0 >> 8) & 1
        print(f" --- {CY}T55x7 Configuration & Information{C0} ---------")
        print(f" Safer key                 : {safer_s}")
        print(f" reserved                  : {resv}")
        print(f" Data bit rate             : {rate}")
        print(f" eXtended mode             : {CY + 'Yes - Warning' + C0 if ext else 'No'}")
        print(f" Modulation                : {mod}")
        print(f" PSK clock frequency       : {_t55_psk_cf((b0 >> 10) & 3, False)}")
        print(f" AOR - Answer on Request   : {_t55_yn((b0 >> 9) & 1)}")
        print(f" OTP - One Time Pad        : "
              f"{(CY if ext else CR) + 'Yes - Warning' + C0 if otp else 'No'}")
        print(f" Max block                 : {(b0 >> 5) & 7}")
        print(f" Password mode             : {_t55_yn((b0 >> 4) & 1)}")
        print(f" Sequence {'Start Marker' if ext else 'Terminator':<12}     : "
              f"{_t55_yn((b0 >> 3) & 1)}")
        print(f" Fast Write                : "
              f"{_t55_yn((b0 >> 2) & 1, warn=not ext)}")
        print(f" Inverse data              : "
              f"{_t55_yn((b0 >> 1) & 1, warn=not ext)}")
        print(f" POR-Delay                 : {_t55_yn(b0 & 1)}")
    print(" -------------------------------------------------------------")
    print(" Raw Data - Page 0, block 0")
    print(f" {CG}{b0:08X}{C0}")
    print()


@lf_t55xx.command("info")
class LFT55xxInfo(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Show T55x7 configuration data ( page 0 blk 0 ) read from the tag. "
            "Use -c to decode given config block data instead of reading the tag."
        )
        parser.epilog = (
            "examples:\n"
            "  lf t55xx info\n"
            "  lf t55xx info -p 11223344\n"
            "  lf t55xx info -c 00083040\n"
            "  lf t55xx info -c 6001805A --q5"
        )
        parser.formatter_class = argparse.RawDescriptionHelpFormatter
        parser.add_argument("-p", "--pwd", type=str, default=None, metavar="<hex>",
                            help="password ( 4 hex bytes )")
        parser.add_argument("-c", "--blk0", type=str, default=None, metavar="<hex>",
                            help="use these data instead ( 4 hex bytes )")
        parser.add_argument("--q5", action="store_true",
                            help="interpret provided data as T5555/Q5 config")
        parser.add_argument("--rf", type=int, default=None, metavar="<n>",
                            help="Bitrate divisor RF/n ( default: from `detect` )")
        parser.add_argument("--mod", choices=("auto", "manchester", "biphase"),
                            default="auto", help="Demod ( default: from `detect` )")
        _t55_add_dl_args(parser)
        return parser

    def before_exec(self, args: argparse.Namespace):
        if args.blk0 is not None:
            return True  # offline decode, no device needed
        return super().before_exec(args)

    def on_exec(self, args: argparse.Namespace):
        dl = _t55_dl(args)
        if args.q5 and args.blk0 is None:
            raise ArgsParserError("Must specify user supplied Q5 data")
        if args.blk0 is not None:
            b0 = int.from_bytes(_t55_hex4(args.blk0, "blk0"), "big")
            _t55_print_info(b0, args.q5)
            return
        rf = args.rf if args.rf is not None else (_T55_DETECTED["rf"] or 32)
        modname = _T55_DETECTED["mod"] if args.mod == "auto" else args.mod
        modcode = 1 if modname == "biphase" else 0
        want = (16, 24) if modcode else (8,)
        pwd = _t55_hex4(args.pwd, "pwd") if args.pwd else None
        for bits in _t55_detect_sources(self.cmd, rf, pwd, modcode, dl):
            res = _t55_lock_config(bits, rf, want)
            if res:
                _t55_print_info(res[0], False)
                return
        print(f"{CR} - no config block found at RF/{rf} {C0}( {CR}{modname}{C0} ){CR}; "
              f"run `lf t55xx detect` or pass --rf/--mod{C0}")


@lf_hid_prox.command("read")
class LFHIDProxRead(LFHIDIdReadArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan hid prox tag and print card format, facility code, card number, issue level and OEM code"
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        format = 0
        if args.format is not None:
            format = HIDFormat[args.format].value
        format, fc, cn1, cn2, il, oem = self.cmd.hidprox_scan(format)
        cn = (cn1 << 32) + cn2
        print(f"HIDProx/{HIDFormat(format)}")
        if fc > 0:
            print(f" FC: {color_string((CG, fc))}")
        if il > 0:
            print(f" IL: {color_string((CG, il))}")
        if oem > 0:
            print(f" OEM: {color_string((CG, oem))}")
        print(f" CN: {color_string((CG, cn))}")


@lf_hid_prox.command("write")
class LFHIDProxWriteT55xx(LFHIDIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write hidprox card data to t55xx"
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        if args.fc is None:
            args.fc = 0
        if args.il is None:
            args.il = 0
        if args.oem is None:
            args.oem = 0
        format = HIDFormat[args.format]
        id = struct.pack(
            ">BIBIBH",
            format.value,
            args.fc,
            (args.cn >> 32),
            args.cn & 0xFFFFFFFF,
            args.il,
            args.oem,
        )
        self.cmd.hidprox_write_to_t55xx(id)
        print(f"HIDProx/{format}")
        if args.fc > 0:
            print(f" FC: {args.fc}")
        if args.il > 0:
            print(f" IL: {args.il}")
        if args.oem > 0:
            print(f" OEM: {args.oem}")
        print(f" CN: {args.cn}")
        print("write done.")


@lf_hid_prox.command("econfig")
class LFHIDProxEconfig(SlotIndexArgsAndGoUnit, LFHIDIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulated hidprox card id"
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.cn is not None:
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.HIDProx:
                print(f"{color_string((CR, 'WARNING'))}: Slot type not set to HIDProx.")
            if args.fc is None:
                args.fc = 0
            if args.il is None:
                args.il = 0
            if args.oem is None:
                args.oem = 0
            format = HIDFormat.H10301
            if args.format is not None:
                format = HIDFormat[args.format]
            id = struct.pack(
                ">BIBIBH",
                format.value,
                args.fc,
                (args.cn >> 32),
                args.cn & 0xFFFFFFFF,
                args.il,
                args.oem,
            )
            self.cmd.hidprox_set_emu_id(id)
            print(" - SET hidprox tag id success.")
        else:
            format, fc, cn1, cn2, il, oem = self.cmd.hidprox_get_emu_id()
            cn = (cn1 << 32) + cn2
            print(" - GET hidprox tag id success.")
            print(f" - HIDProx/{HIDFormat(format)}")
            if fc > 0:
                print(f"   FC: {color_string((CG, fc))}")
            if il > 0:
                print(f"   IL: {color_string((CG, il))}")
            if oem > 0:
                print(f"   OEM: {color_string((CG, oem))}")
            print(f"   CN: {color_string((CG, cn))}")


@lf_ioprox.command("read")
class LFIOProxRead(LFIOProxReadArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Scan ioProx tag and print version, facility, card number and raw"
        )
        return self.add_card_arg(parser, required=False)

    def on_exec(self, args: argparse.Namespace):
        ver, fc, cn, raw8, *futureuse = self.cmd.ioprox_scan()
        _print_ioprox(ver, fc, cn, raw8)
        print(f"   Facility: {color_string((CG, f'{fc} [0x{fc:02X}]'))}")


@lf_ioprox.command("write")
class LFIOProxWriteT55xx(LFIOProxIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write ioProx card data to t55xx"
        return self.add_card_arg(parser, required=False)

    def on_exec(self, args: argparse.Namespace):
        # defaults
        ver = args.ver if args.ver is not None else 1
        fc = args.fc if args.fc is not None else 0
        cn = args.cn if args.cn is not None else 0

        # raw8 priority
        if args.raw8 is not None:
            raw8 = self.parse_raw8(args.raw8)
            ver, fc, cn, raw8, *futureuse = self.cmd.ioprox_decode_raw(raw8)
        else:
            res = self.cmd.ioprox_compose_id(ver, fc, cn)
            raw8 = res[3]

        payload16 = struct.pack(">BBH8s4x", ver & 0xFF, fc & 0xFF, cn & 0xFFFF, raw8)
        result = self.cmd.ioprox_write_to_t55xx(payload16)

        print(f"ioProx XSF format")
        print(f"   Version: {color_string((CG, ver))}")
        print(f"   Facility: {color_string((CG, f'{fc} [0x{fc:02X}]'))}")
        print(f"   ID: {color_string((CY, cn))}")
        print(f"   Raw: {color_string((CY, raw8.hex().upper()))}")
        print("Write done.")


@lf_ioprox.command("econfig")
class LFIOProxEconfig(SlotIndexArgsAndGoUnit, LFIOProxIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set/Get emulated ioProx card id ( stored in slot )"
        self.add_slot_args(parser)
        self.add_card_arg(
            parser, required=False
        )  # SET when --cn or --raw present; GET otherwise
        return parser

    def on_exec(self, args: argparse.Namespace):
        do_set = (
            (args.cn is not None)
            or (args.raw8 is not None)
            or (args.fc is not None)
            or (args.ver is not None)
        )

        if do_set:
            # warn if slot isn't ioProx
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.ioProx:
                print(f"{color_string((CR, 'WARNING'))}: Slot type not set to IOProx.")

            # defaults
            ver = args.ver if args.ver is not None else 1
            fc = args.fc if args.fc is not None else 0
            cn = args.cn if args.cn is not None else 0

            # raw8 priority
            if args.raw8 is not None:
                raw8 = self.parse_raw8(args.raw8)
                ver, fc, cn, raw8, *futureuse = self.cmd.ioprox_decode_raw(raw8)
            else:
                res = self.cmd.ioprox_compose_id(ver, fc, cn)
                raw8 = res[3]

            payload16 = struct.pack(
                ">BBH8s4x", ver & 0xFF, fc & 0xFF, cn & 0xFFFF, raw8
            )

            result = self.cmd.ioprox_set_emu_id(payload16)

            print(f"ioProx XSF format")
            print(f"   Version: {color_string((CG, ver))}")
            print(f"   Facility: {color_string((CG, f'{fc} [0x{fc:02X}]'))}")
            print(f"   ID: {color_string((CY, cn))}")
            print(f"   Raw: {color_string((CY, raw8.hex().upper()))}")

        else:
            # GET
            ver, fc, cn, raw8, *futureuse = self.cmd.ioprox_get_emu_id()
            print(f"ioProx XSF format")
            print(f"   Version: {color_string((CG, ver))}")
            print(f"   Facility: {color_string((CG, f'{fc} [0x{fc:02X}]'))}")
            print(f"   ID: {color_string((CY, cn))}")
            print(f"   Raw: {color_string((CY, raw8.hex().upper()))}")


def pac_decode_raw(raw: bytes) -> bytes:
    """Decode 16-byte T55XX bitstream to 8-byte card ID.

    Validates sync, UART framing, header, and checksum.
    """
    if len(raw) != 16:
        raise ValueError("Raw data must be exactly 16 bytes ( 128 bits )")

    def get_bit(pos):
        return (raw[pos >> 3] >> (7 - (pos & 7))) & 1

    # Sync marker
    for i in range(8):
        if not get_bit(i):
            raise ValueError("Invalid sync marker ( expected 0xFF )")

    decoded = []
    for f in range(12):
        start = 8 + f * 10
        if get_bit(start):
            raise ValueError(f"Invalid start bit in UART frame {f}")
        byte_val = 0
        ones = 0
        for i in range(7):
            if get_bit(start + 1 + i):
                byte_val |= 1 << i
                ones += 1
        if get_bit(start + 8):
            ones += 1
        if (ones & 1) == 0:
            raise ValueError(f"Parity error in UART frame {f}")
        if not get_bit(start + 9):
            raise ValueError(f"Invalid stop bit in UART frame {f}")
        decoded.append(byte_val)

    if decoded[0] != 0x02:
        raise ValueError(f"Invalid STX: 0x{decoded[0]:02X}")
    if decoded[1] != 0x32 or decoded[2] != 0x30:
        raise ValueError("Invalid header ( expected '20' )")

    card_id = bytes(decoded[3:11])
    xor_check = 0
    for b in card_id:
        xor_check ^= b
    if xor_check != decoded[11]:
        raise ValueError(
            f"Checksum error: expected 0x{xor_check:02X}, got 0x{decoded[11]:02X}"
        )

    return card_id


@lf_pac.command("read")
class LFPacRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan PAC/Stanley tag and print card ID"
        return parser

    def on_exec(self, args: argparse.Namespace):
        card_id = self.cmd.pac_scan()
        card_id_ascii = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in card_id)
        raw = pac_encode_raw(card_id)
        print(
            f" PAC/Stanley - CN: {color_string((CG, card_id_ascii))} | Raw: {raw.hex().upper()}"
        )


class LFPacIdArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        group = parser.add_mutually_exclusive_group(required=required)
        group.add_argument(
            "--cn",
            type=str,
            help="Card number ( 8 ASCII characters, e.g. CARD0001 )",
            metavar="<ascii>",
        )
        group.add_argument(
            "--raw",
            type=str,
            help="T55XX bitstream ( 32 hex chars, PM3 raw format )",
            metavar="<hex>",
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        if args.cn is not None:
            if len(args.cn) != 8:
                raise ArgsParserError("Card number must be exactly 8 characters")
            try:
                args.id = args.cn.encode("ascii").hex()
            except UnicodeEncodeError:
                raise ArgsParserError("Card number must be ASCII characters only")
        elif args.raw is not None:
            if not re.match(r"^[a-fA-F0-9]{32}$", args.raw):
                raise ArgsParserError(
                    "Raw must be exactly 32 hex characters ( 128-bit T55XX bitstream )"
                )
            try:
                card_id = pac_decode_raw(bytes.fromhex(args.raw))
            except ValueError as e:
                raise ArgsParserError(f"Invalid PAC raw data: {e}")
            args.id = card_id.hex()
        else:
            args.id = None
            return True
        # PAC uses 7-bit UART frames; MSB of each byte is not encoded
        id_bytes = bytes.fromhex(args.id)
        if any(b > 0x7F for b in id_bytes):
            raise ArgsParserError(
                "PAC card IDs are 7-bit only ( each byte must be 0x00-0x7F )"
            )
        return True

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError("Please implement this")

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


@lf_pac.command("write")
class LFPacWriteT55xx(LFPacIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write PAC/Stanley id to T55xx"
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        id_bytes = bytes.fromhex(args.id)
        self.cmd.pac_write_to_t55xx(id_bytes)
        id_ascii = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in id_bytes)
        raw = pac_encode_raw(id_bytes)
        print(f" - PAC/Stanley write done - CN: {id_ascii} | Raw: {raw.hex().upper()}")


@lf_pac.command("econfig")
class LFPacEconfig(SlotIndexArgsAndGoUnit, LFPacIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulated PAC/Stanley card ID"
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.id is not None:
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.PAC:
                print(f"{color_string((CR, 'WARNING'))}: Slot type not set to PAC.")
            self.cmd.pac_set_emu_id(bytes.fromhex(args.id))
            print(" - Set PAC/Stanley tag id success.")
        else:
            response = self.cmd.pac_get_emu_id()
            card_id_ascii = "".join(
                chr(b) if 0x20 <= b < 0x7F else "." for b in response
            )
            raw = pac_encode_raw(response)
            print(" - Get PAC/Stanley tag id success.")
            print(f"CN: {card_id_ascii} | Raw: {raw.hex().upper()}")


def _print_paradox(data: bytes):
    fc, card_id, crc = paradox_fields(data)
    print(" Paradox")
    print(f"   Data: {color_string((CY, data.hex().upper()))}")
    print(f"   FC: {color_string((CG, fc))}")
    print(f"   Card: {color_string((CG, card_id))}")
    print(f"   CRC: {color_string((CG, crc))} ( {paradox_crc_status(data)} )")


def write_and_verify_paradox(cmd, id_bytes: bytes) -> bool:
    """Write, then read the T55xx back once and compare the 44 transmitted bits."""
    cmd.paradox_write_to_t55xx(id_bytes)
    print(f" - Paradox ID write command sent: {id_bytes.hex().upper()}")
    response = cmd.paradox_scan_response()
    if response.status == Status.LF_TAG_NO_FOUND:
        print(" - Paradox T55xx write submitted; read-back failed: tag not found.")
        return False
    if response.status != Status.LF_TAG_OK:
        raise UnexpectedResponseError(f"Paradox T55xx read-back failed: status 0x{int(response.status):02X}")
    readback = response.parsed
    if not isinstance(readback, (bytes, bytearray)) or len(readback) != 6:
        raise UnexpectedResponseError("Paradox T55xx read-back returned invalid data")
    expected_wire = paradox_wire_payload(id_bytes)
    readback_wire = paradox_wire_payload(bytes(readback))
    if expected_wire != readback_wire:
        print(" - Paradox T55xx write submitted; read-back mismatch.")
        print(f"   Expected 44 bits: {expected_wire.hex().upper()}")
        print(f"   Read-back 44 bits: {readback_wire.hex().upper()}")
        return False
    print(" - Paradox T55xx write verified: read-back matches 44 data bits.")
    return True


@lf_paradox.command("read")
class LFParadoxRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan Paradox tag and print card data"
        return parser

    def on_exec(self, args: argparse.Namespace):
        _print_paradox(bytes(self.cmd.paradox_scan()))


@lf_paradox.command("write")
class LFParadoxWriteT55xx(LFParadoxIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write Paradox card data to t55xx"
        return self.add_card_arg(parser)

    def on_exec(self, args: argparse.Namespace):
        id_bytes = self.resolve_id_bytes(args)
        if id_bytes is None:
            raise ArgsParserError("Specify --id, or both --fc and --cn")
        write_and_verify_paradox(self.cmd, id_bytes)


@lf_paradox.command("econfig")
class LFParadoxEconfig(SlotIndexArgsAndGoUnit, LFParadoxIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set or get emulated Paradox card data"
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        id_bytes = self.resolve_id_bytes(args)
        if id_bytes is not None:
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.Paradox:
                print(f"{color_string((CR, 'WARNING'))}: Slot type not set to Paradox.")
            self.cmd.paradox_set_emu_id(id_bytes)
            print(" - Set Paradox tag data success.")
        else:
            data = bytes(self.cmd.paradox_get_emu_id())
            print(" - Get Paradox tag data success.")
            _print_paradox(data)


@lf_viking.command("read")
class LFVikingRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan Viking tag and print id"
        return parser

    def on_exec(self, args: argparse.Namespace):
        id = self.cmd.viking_scan()
        _print_viking(id)


@lf_viking.command("write")
class LFVikingWriteT55xx(LFVikingIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write Viking id to t55xx"
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        id_hex = args.id
        id_bytes = bytes.fromhex(id_hex)
        self.cmd.viking_write_to_t55xx(id_bytes)
        print(f" - Viking ID(8H): {id_hex} write done.")


@lf_idteck.command("write")
class LFIdteckWriteT55xx(LFIdteckIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Clone an IDTECK PSK1 frame onto a T55xx tag."
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        id_hex = args.id
        id_bytes = bytes.fromhex(id_hex)
        self.cmd.idteck_write_to_t55xx(id_bytes)
        print(f" - IDTECK frame {id_hex} written to T55xx.")


@lf_idteck.command("econfig")
class LFIdteckEconfig(SlotIndexArgsAndGoUnit, LFIdteckIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Get or set the IDTECK emulated id on a slot. "
            "Provide --id to set; omit it to read back the current value."
        )
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.id is not None:
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.IDTECK:
                print(
                    f"{color_string((CR, 'WARNING'))}: Slot LF type is not IDTECK. "
                    f"Set it with: hw slot type -s <n> -t IDTECK"
                )
            self.cmd.idteck_set_emu_id(bytes.fromhex(args.id))
            print(f" - IDTECK emu id set to {args.id.upper()}.")
        else:
            response = self.cmd.idteck_get_emu_id()
            info = _idteck_frame_info(response)
            print(f" - IDTECK emu id: {response.hex().upper()}")
            print(
                f"   Preamble : {info['preamble_hex']}"
                + (
                    ""
                    if info["preamble_valid"]
                    else f"  {color_string((CR, '(not IDTK)'))}"
                )
            )
            print(f"   Payload  : {info['payload_hex']}")
            print(f"   Card ID  : {info['card_id']} ( 0x{info['card_id']:06X} )")
            chk_tag = (
                color_string((CG, "ok"))
                if info["checksum_valid"]
                else color_string((CY, "mismatch"))
            )
            print(
                f"   Checksum : 0x{info['checksum']:02X} ( expected 0x{info['checksum_expected']:02X}, {chk_tag} )"
            )


@lf.command("clone")
class LFT55xxClone(ReaderRequiredUnit):
    """
    Clone a scanned or manually-specified LF card ID onto a blank T55xx tag.

    Supported types and their required arguments:

      em410x   --id <10 hex>         e.g. --id DEADBEEF88
      electra  --id <26 hex>         e.g. --id DEADBEEF880102030405060708
      hid      -f <format> --cn <n>  e.g. -f H10301 --fc 10 --cn 1234
      ioprox   --ver <n> --fc <n> --cn <n>   OR   --raw8 <16 hex>
      paradox  --id <12 hex>         e.g. --id 123456789AB0
      pac      --id <8 ASCII>        e.g. --id 11223344
      viking   --id <8 hex>          e.g. --id DEADBEEF
      idteck   --id <16 hex>         e.g. --id 4944544BDEADBEEF
                                      (or 8 hex for payload only; preamble auto-prepended)

    Only supported on Chameleon Ultra (Lite has no LF writer).
    """

    TYPES = ["em410x", "electra", "hid", "ioprox", "paradox", "pac", "viking", "idteck"]

    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Clone a LF card ID onto a blank T55xx tag.\n"
            "Supported types: em410x, electra, hid, ioprox, paradox, pac, viking, idteck.\n"
            "Only supported on Chameleon Ultra ( Lite has no LF writer )."
        )
        parser.add_argument(
            "-t",
            "--type",
            type=str,
            required=True,
            choices=self.TYPES,
            metavar="TYPE",
            help="Card type: " + ", ".join(self.TYPES),
        )
        # EM410x / Electra / Viking
        parser.add_argument(
            "--id",
            type=str,
            required=False,
            metavar="HEX",
            help="Card ID in hex: 10 for em410x, 26 for electra, 12 for paradox, 8 for viking, 8 or 16 for idteck; 8 ASCII chars for pac",
        )
        # HID Prox
        parser.add_argument(
            "-f",
            "--format",
            type=str,
            required=False,
            choices=[x.name for x in HIDFormat],
            metavar="FORMAT",
            help="HID Prox format, e.g. H10301 ( required for hid type )",
        )
        parser.add_argument(
            "--fc",
            type=int,
            required=False,
            metavar="INT",
            help="Facility code ( HID / ioProx )",
        )
        parser.add_argument(
            "--cn",
            type=int,
            required=False,
            metavar="INT",
            help="Card number ( HID / ioProx )",
        )
        parser.add_argument(
            "--il",
            type=int,
            required=False,
            metavar="INT",
            help="Issue level ( HID, optional )",
        )
        parser.add_argument(
            "--oem",
            type=int,
            required=False,
            metavar="INT",
            help="OEM code ( HID, optional )",
        )
        # ioProx
        parser.add_argument(
            "--ver",
            type=int,
            required=False,
            metavar="INT",
            help="Version byte ( ioProx )",
        )
        parser.add_argument(
            "--raw8",
            type=str,
            required=False,
            metavar="HEX",
            help="ioProx raw 8 bytes in hex, e.g. 007854E03A5D65AB",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        # Clone requires LF writer — only available on Chameleon Ultra (not Lite)
        if self.cmd.get_device_model() != 0:
            print(
                f" - Error: LF clone requires Chameleon Ultra. Lite has no LF writer."
            )
            return
        t = args.type

        if t in ("em410x", "electra"):
            if args.id is None:
                raise ArgsParserError("--id is required for em410x / electra")
            expected = 10 if t == "em410x" else 26
            if not re.match(r"^[a-fA-F0-9]{" + str(expected) + r"}$", args.id):
                raise ArgsParserError(
                    f"--id must be exactly {expected} hex characters for {t}"
                )
            id_bytes = bytes.fromhex(args.id)
            self.cmd.em410x_write_to_t55xx(id_bytes)
            label = "EM410x Electra" if t == "electra" else "EM410x"
            print(f" - {label} ID cloned to T55xx: {args.id.upper()}")

        elif t == "hid":
            if args.format is None:
                raise ArgsParserError("-f/--format is required for hid")
            if args.cn is None:
                raise ArgsParserError("--cn is required for hid")
            fmt = HIDFormat[args.format]
            fc = args.fc if args.fc is not None else 0
            il = args.il if args.il is not None else 0
            oem = args.oem if args.oem is not None else 0
            LFHIDIdArgsUnit.check_limits(fmt.value, fc, args.cn, il, oem)
            cn = args.cn
            id_bytes = struct.pack(
                ">BIBIBH",
                fmt.value,
                fc,
                (cn >> 32),
                cn & 0xFFFFFFFF,
                il,
                oem,
            )
            self.cmd.hidprox_write_to_t55xx(id_bytes)
            print(f" - HID Prox cloned to T55xx")
            print(f"   Format : {fmt.name}")
            if fc:
                print(f"   FC     : {fc}")
            if il:
                print(f"   IL     : {il}")
            if oem:
                print(f"   OEM    : {oem}")
            print(f"   CN     : {cn}")

        elif t == "ioprox":
            ver = args.ver if args.ver is not None else 1
            fc = int(args.fc) if args.fc is not None else 0
            cn = args.cn if args.cn is not None else 0
            if args.raw8 is not None:
                raw8 = LFIOProxIdArgsUnit.parse_raw8(args.raw8)
                ver, fc, cn, raw8, *_ = self.cmd.ioprox_decode_raw(raw8)
            else:
                res = self.cmd.ioprox_compose_id(ver, fc, cn)
                raw8 = res[3]
            payload16 = struct.pack(
                ">BBH8s4x", ver & 0xFF, fc & 0xFF, cn & 0xFFFF, raw8
            )
            self.cmd.ioprox_write_to_t55xx(payload16)
            print(f" - ioProx cloned to T55xx")
            print(f"   Ver    : {ver}")
            print(f"   FC     : {fc} [0x{fc:02X}]")
            print(f"   CN     : {cn}")
            print(f"   Raw8   : {raw8.hex().upper()}")

        elif t == "pac":
            if args.id is None:
                raise ArgsParserError("--id is required for pac ( 8 ASCII characters )")
            if len(args.id) != 8:
                raise ArgsParserError("--id must be exactly 8 ASCII characters for pac")
            id_bytes = args.id.encode("ascii")
            self.cmd.pac_write_to_t55xx(id_bytes)
            print(f" - PAC/Stanley ID cloned to T55xx: {args.id}")

        elif t == "paradox":
            if args.id is None:
                raise ArgsParserError("--id is required for paradox")
            if not re.match(r"^[a-fA-F0-9]{12}$", args.id):
                raise ArgsParserError(
                    "--id must be exactly 12 hex characters for paradox"
                )
            write_and_verify_paradox(self.cmd, bytes.fromhex(args.id))

        elif t == "viking":
            if args.id is None:
                raise ArgsParserError("--id is required for viking")
            if not re.match(r"^[a-fA-F0-9]{8}$", args.id):
                raise ArgsParserError(
                    "--id must be exactly 8 hex characters for viking"
                )
            id_bytes = bytes.fromhex(args.id)
            self.cmd.viking_write_to_t55xx(id_bytes)
            print(f" - Viking ID cloned to T55xx: {args.id.upper()}")

        elif t == "idteck":
            if args.id is None:
                raise ArgsParserError("--id is required for idteck ( 8 or 16 hex )")
            if re.match(r"^[a-fA-F0-9]{16}$", args.id):
                id_hex = args.id
            elif re.match(r"^[a-fA-F0-9]{8}$", args.id):
                id_hex = "4944544B" + args.id  # prepend "IDTK" preamble
            else:
                raise ArgsParserError("--id must be 8 or 16 hex characters for idteck")
            id_bytes = bytes.fromhex(id_hex)
            self.cmd.idteck_write_to_t55xx(id_bytes)
            print(f" - IDTECK frame cloned to T55xx: {id_hex.upper()}")


@lf_generic.command("adcread")
class LFADCGenericRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Read ADC and return the array"
        return parser

    def on_exec(self, args: argparse.Namespace):
        resp = self.cmd.adc_generic_read()

        if resp is not None:
            print(f"generic read data[{len(resp)}]:")
            width = 50
            for i in range(0, len(resp), width):
                chunk = resp[i : i + width]
                hexpart = " ".join(f"{b:02x}" for b in chunk)
                binpart = "".join("1" if b >= 0xBF else "0" for b in chunk)
                print(f"{i:04x} {hexpart:<{width * 3}} {binpart}")

            avg = 0
            for val in resp:
                avg += val
            print(f"avg: {hex(round(avg / len(resp)))}")
        else:
            print("generic read error")


@lf_em_410x.command("econfig")
class LFEM410xEconfig(SlotIndexArgsAndGoUnit, LFEMIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulated em410x card id"
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.id is not None:
            self.cmd.em410x_set_emu_id(bytes.fromhex(args.id))
            print(" - Set em410x tag id success.")
        else:
            response = self.cmd.em410x_get_emu_id()
            print(" - Get em410x tag id success.")
            print(f"ID: {response.hex()}")


@lf_viking.command("econfig")
class LFVikingEconfig(SlotIndexArgsAndGoUnit, LFVikingIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulated Viking card id"
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.id is not None:
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.Viking:
                print(f"{color_string((CR, 'WARNING'))}: Slot type not set to Viking.")
            self.cmd.viking_set_emu_id(bytes.fromhex(args.id))
            print(" - Set Viking tag id success.")
        else:
            response = self.cmd.viking_get_emu_id()
            print(" - Get Viking tag id success.")
            print(f"ID: {response.hex().upper()}")


@lf_jablotron.command("read")
class LFJablotronRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan Jablotron tag and print id"
        return parser

    def on_exec(self, args: argparse.Namespace):
        id = self.cmd.jablotron_scan()
        _print_jablotron(id)


def pyramid_decode(raw: bytes):
    """Decode a 16-byte (128-bit) Farpointe/Pyramid frame.

    Mirrors Proxmark's demodPyramid: strip the odd-parity bit from every 8-bit
    group of bits 8..127 (15 groups -> 105 data bits), find the leading-1
    format sentinel, then read facility code / card number per the detected
    format length. Returns (fmt_len, facility_code_or_None, card_number).
    """
    if len(raw) != 16:
        raise ValueError("Pyramid frame must be exactly 16 bytes ( 128 bits )")
    bits = [(raw[i >> 3] >> (7 - (i & 7))) & 1 for i in range(128)]

    # strip odd parity: 15 groups of 8 (bits 8..127) -> 105 data bits
    dep = []
    for word in range(8, 128, 8):
        dep.extend(bits[word:word + 7])  # keep 7 data bits, drop parity

    def d2i(off, n):
        v = 0
        for i in range(n):
            v = (v << 1) | dep[off + i]
        return v

    # leading-1 sentinel marks the start of the format field
    j = next((i for i, v in enumerate(dep) if v), len(dep))
    fmt_len = len(dep) - j - 8

    if fmt_len == 26:
        return fmt_len, d2i(73, 8), d2i(81, 16)
    elif fmt_len == 45:
        return 42, d2i(53, 10), d2i(63, 32)
    else:
        return fmt_len, None, d2i(81, 16)


@lf_pyramid.command("read")
class LFPyramidRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan a Farpointe/Pyramid tag and print card number and raw frame"
        return parser

    def on_exec(self, args: argparse.Namespace):
        raw = self.cmd.pyramid_scan()
        fmt_len, fc, card = pyramid_decode(raw)
        print("Farpointe/Pyramid")
        print(f"   Format length: {color_string((CG, str(fmt_len)))}")
        if fc is not None:
            print(f"   Facility:      {color_string((CG, f'{fc} [0x{fc:02X}]'))}")
        print(f"   Card number:   {color_string((CY, str(card)))}")
        print(f"   Raw:           {color_string((CY, raw.hex().upper()))}")


@lf_jablotron.command("write")
class LFJablotronWriteT55xx(LFJablotronIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Write Jablotron id to t55xx"
        return self.add_card_arg(parser, required=True)

    def on_exec(self, args: argparse.Namespace):
        id_hex = args.id
        id_bytes = bytes.fromhex(id_hex)
        self.cmd.jablotron_write_to_t55xx(id_bytes)
        print(f" - Jablotron ID: {id_hex.upper()} write done.")


@lf_jablotron.command("econfig")
class LFJablotronEconfig(SlotIndexArgsAndGoUnit, LFJablotronIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Set emulated Jablotron card id"
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.id is not None:
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.Jablotron:
                print(
                    f"{color_string((CR, 'WARNING'))}: Slot type not set to Jablotron."
                )
            self.cmd.jablotron_set_emu_id(bytes.fromhex(args.id))
            print(" - Set Jablotron tag id success.")
        else:
            response = self.cmd.jablotron_get_emu_id()
            card_id = jablotron_card_id(response)
            print(" - Get Jablotron tag id success.")
            print(f"ID: {response.hex().upper()}")
            print(f"Card: {card_id}")


@lf_em_4x05.command("read")
class LFEm4x05Read(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Scan EM4x05 or EM4x69 tag ( reader-talk-first ) and print config, UID"
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        try:
            pwd = int(args.pwd, 16) if hasattr(args, "pwd") and args.pwd else 0
        except ValueError:
            print(f"{CR}Invalid password, expected hex{C0}")
            return
        config, uid, uid_hi, is_em4x69, uid_block = self.cmd.em4x05_scan(pwd=pwd)
        tag_label = "EM4x69" if is_em4x69 else "EM4x05"
        rl = bool((config >> 6) & 1)
        print(f" Tag type : {CG}{tag_label}{C0}")
        print(f" Config   : {CG}{config:#010x}{C0}")
        print(f" UID block: {CG}{uid_block}{C0}")
        if rl:
            print(
                f" Auth     : {CG}LOGIN used {C0}( {CG}pwd={args.pwd.upper() if hasattr(args, 'pwd') and args.pwd else '00000000'}{C0} )"
            )
        if is_em4x69:
            uid64 = (uid_hi << 32) | uid
            print(f" UID ( 64 ) : {CG}{uid64:016x}{C0}")
        else:
            print(f" UID      : {CG}{uid:08x}{C0}")


@lf.command("sniff")
class LFSniff(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Capture raw LF field ADC samples ( 125kHz, 8µs/sample ). "
            "~0x80 = field on, lower values = gap or no field."
        )
        parser.add_argument(
            "--timeout",
            type=int,
            default=2000,
            metavar="MS",
            help="Capture duration in milliseconds ( default: 2000, max: 10000, firmware blocks for full duration )",
        )
        parser.add_argument(
            "--out",
            type=str,
            default=None,
            metavar="FILE",
            help="Save raw samples to binary file ( for offline analysis )",
        )
        parser.add_argument(
            "--hex", action="store_true", help="Print hex dump of samples to screen"
        )
        parser.add_argument(
            "--passive", action="store_true",
            help="Keep this device's own LF field OFF during capture — use when "
                 "observing another ACTIVE transmitter ( e.g. another Chameleon in "
                 "emulation mode ) facing this one, so this device's own carrier "
                 "doesn't beat against / dominate the capture.",
        )
        return parser

    def on_exec(self, args: argparse.Namespace):
        timeout = max(1, min(10000, args.timeout))
        mode_str = "passively ( own field off )" if args.passive else "at 125kHz ( 8µs/sample )"
        print(f" Capturing LF field for {timeout}ms {mode_str}...")
        resp = self.cmd.lf_sniff(timeout_ms=timeout, passive=args.passive)

        if resp.status != Status.LF_TAG_OK or not resp.data:
            print(f"{CR}No samples captured{C0}")
            return

        import chameleon_cli_unit as _self_mod

        data = bytes(resp.data)
        rate_us = 6 if args.passive else 8  # TIMER3 166.67kHz vs field-PWM 125kHz
        _self_mod._last_capture = data
        _self_mod._last_capture_rate_us = rate_us

        n = len(data)
        duration_ms = n * rate_us / 1000
        print(f" Captured : {CG}{n}{C0} bytes ( {duration_ms:.1f}ms @ {1000//rate_us}kHz )")

        mn = min(data)
        mx = max(data)
        mean = sum(data) // len(data)
        print(
            f" Range    : {CG}0x{mn:02x}{C0} – {CG}0x{mx:02x}{C0}  mean: {CG}0x{mean:02x}{C0}"
        )

        # Detect real field gaps — they drop to near zero (0x00-0x40),
        # well below the steady carrier (~0xb0). Use half of mean as threshold
        # to avoid false positives from the antenna startup transient.
        gap_threshold = mean // 2
        # Skip first 200 samples (1.6ms) to ignore startup ringing
        steady_data = data[200:]
        gap_count = sum(1 for b in steady_data if b < gap_threshold)
        if gap_count > 0:
            print(
                f" Gaps     : {CG}{gap_count}{C0} samples below 0x{gap_threshold:02x} ( real field drops )"
            )
        else:
            print(
                f" Gaps     : {CR}none detected — flat carrier {C0}( {CR}no gap commands sent{C0} )"
            )

        if args.hex:
            print()
            print(f"  addr  {'hex bytes':47s}  level")
            print(f"  ----  {'-'*47}  ----------------")
            for i in range(0, min(n, 256), 16):
                row = data[i : i + 16]
                hex_part = " ".join(f"{b:02x}" for b in row)
                bar = ""
                for b in row:
                    if b < 0x10:
                        bar += "_"  # gap / field off
                    elif b < 0x40:
                        bar += "."  # ringing decay
                    elif b < 0x80:
                        bar += "-"  # low
                    elif b < 0xA0:
                        bar += "+"  # mid
                    elif b < 0xC0:
                        bar += "o"  # steady carrier
                    elif b < 0xE0:
                        bar += "O"  # high
                    else:
                        bar += "#"  # clipped 0xff
                print(f"  {i:04x}  {hex_part:<47s}  {bar}")
            if n > 256:
                print(f"  ... ( {n - 256} more bytes, use --out to save all )")
            print()
            print("  _ gap  . ringing  - low  + mid  o carrier  O high  # clipped")

        if args.out:
            try:
                with open(args.out, "wb") as f:
                    f.write(data)
                print(f" Saved    : {CG}{args.out}{C0} ( {n} bytes )")
            except Exception as e:
                print(f"{CR}Failed to save: {e}{C0}")


class LFIndalaIdArgsUnit(DeviceRequiredUnit):
    @staticmethod
    def add_card_arg(parser: ArgumentParserNoExit, required=False):
        group = parser.add_mutually_exclusive_group(required=required)
        group.add_argument(
            "-r",
            "--raw",
            type=str,
            help="Raw 64-bit frame ( 16 hex chars )",
            metavar="<hex>",
        )
        group.add_argument(
            "--fc",
            type=int,
            dest="_indala_fc",
            help="Facility code ( 26-bit format, use with --cn )",
            metavar="<dec>",
        )
        parser.add_argument(
            "--cn",
            type=int,
            dest="_indala_cn",
            help="Card number ( 26-bit format, use with --fc )",
            metavar="<dec>",
        )
        return parser

    def before_exec(self, args: argparse.Namespace):
        if not super().before_exec(args):
            return False
        fc = getattr(args, "_indala_fc", None)
        cn = getattr(args, "_indala_cn", None)
        if fc is not None or cn is not None:
            if fc is None or cn is None:
                raise ArgsParserError("--fc and --cn must be used together")
            if not (0 <= fc <= 255):
                raise ArgsParserError("FC must be 0-255")
            if not (0 <= cn <= 65535):
                raise ArgsParserError("CN must be 0-65535")
            args.raw = indala_encode_raw(fc, cn).hex()
        if args.raw is not None and not re.match(r"^[a-fA-F0-9]{16}$", args.raw):
            raise ArgsParserError("Raw must be exactly 16 hex characters")
        return True

    def args_parser(self) -> ArgumentParserNoExit:
        raise NotImplementedError("Please implement this")

    def on_exec(self, args: argparse.Namespace):
        raise NotImplementedError("Please implement this")


@lf_indala.command("read")
class LFIndalaRead(ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = "Scan for an Indala tag"
        return parser

    def on_exec(self, args: argparse.Namespace):
        resp = self.cmd.indala_scan()
        if resp.status != Status.LF_TAG_OK:
            print(f" Indala scan failed: {resp.status}")
            return
        _print_indala(resp.data)


@lf_indala.command("write")
class LFIndalaWriteT55xx(LFIndalaIdArgsUnit, ReaderRequiredUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Clone Indala tag to T55XX ( use -r <hex>, or --fc <n> --cn <n> )"
        )
        parser = self.add_card_arg(parser, required=True)
        return parser

    def on_exec(self, args: argparse.Namespace):
        id_bytes = bytes.fromhex(args.raw)
        self.cmd.indala_write_to_t55xx(id_bytes)
        print(f" {indala_format_output(id_bytes)}")
        print(" Write done. Verify with 'lf indala read'.")


@lf_indala.command("econfig")
class LFIndalaEconfig(SlotIndexArgsAndGoUnit, LFIndalaIdArgsUnit):
    def args_parser(self) -> ArgumentParserNoExit:
        parser = ArgumentParserNoExit()
        parser.description = (
            "Get or set the Indala emulated frame on a slot. "
            "Provide -r <hex> or --fc/--cn to set; omit to read back the current value."
        )
        self.add_slot_args(parser)
        self.add_card_arg(parser)
        return parser

    def on_exec(self, args: argparse.Namespace):
        if args.raw is not None:
            slotinfo = self.cmd.get_slot_info()
            selected = SlotNumber.from_fw(self.cmd.get_active_slot())
            lf_tag_type = TagSpecificType(slotinfo[selected - 1]["lf"])
            if lf_tag_type != TagSpecificType.Indala:
                print(
                    f"{color_string((CR, 'WARNING'))}: Slot LF type is not Indala. "
                    f"Set it with: hw slot type -s <n> -t Indala"
                )
            self.cmd.indala_set_emu_id(bytes.fromhex(args.raw))
            print(f" - Indala emu frame set to {args.raw.upper()}.")
        else:
            response = self.cmd.indala_get_emu_id()
            print(" - Get Indala emu frame success.")
            print(f" {indala_format_output(response)}")
