"""
Self-contained Nordic Secure DFU controller with pluggable transports.

Speaks the nRF5 SDK Secure DFU object protocol directly, so `hw flash` can
push a DFU package without nrfutil or any external tool, over either:

  * Serial / USB-CDC  -> SerialTransport   (SLIP framing, Get-Serial-MTU)
  * BLE               -> BleTransport       (Nordic DFU service 0xFE59, bleak)

The object-level state machine (select/create/write/checksum/execute, running
CRC-32, PRN, retry) is identical on both and lives in SecureDFU; only framing
and the physical read/write differ per transport. This mirrors the flasher the
ChameleonUltraGUI / Sailfish frontends use against this same bootloader. The
package is unpacked by the caller and the bootloader validates the signature.
"""

import os
import struct
import sys
import time
import zlib


# --- Secure DFU opcodes (nRF5 SDK nrf_dfu_req_handler) ------------------------
class DfuOp:
    CREATE_OBJECT = 0x01
    SET_PRN = 0x02
    CALC_CHECKSUM = 0x03
    EXECUTE = 0x04
    SELECT_OBJECT = 0x06
    GET_SERIAL_MTU = 0x07  # serial transport only
    WRITE_OBJECT = 0x08  # serial transport only (BLE writes the packet char)
    RESPONSE = 0x60


DFU_RESULT = {
    0x00: "invalid code",
    0x01: "success",
    0x02: "opcode not supported",
    0x03: "invalid parameter",
    0x04: "insufficient resources",
    0x05: "invalid object",
    0x06: "invalid signature",
    0x07: "unsupported object type",
    0x08: "operation not permitted",
    0x0A: "operation failed",
    0x0B: "extended error",
}

OBJ_TYPE_COMMAND = 0x01  # init packet (.dat)
OBJ_TYPE_DATA = 0x02  # firmware image (.bin)

# Nordic USB DFU (serial) VID/PID for the Chameleon bootloader.
DFU_VID = 0x1915
DFU_PID = 0x521F

# Nordic Secure DFU BLE service + characteristics.
DFU_SERVICE_UUID = "0000fe59-0000-1000-8000-00805f9b34fb"
DFU_CONTROL_UUID = "8ec90001-f315-4f60-9fb8-838830daea50"  # commands + notify
DFU_PACKET_UUID = "8ec90002-f315-4f60-9fb8-838830daea50"  # object data


class DFUError(Exception):
    pass


class DFURemoteError(DFUError):
    """Device returned an error response (distinct from no response at all)."""


class DFUTransferError(DFUError):
    """Recoverable mid-transfer error (offset/CRC mismatch) -> retry object."""


# Raw app write verify failures: 0xA0 | fw_err_t (firmware/common/fw_ident.h)
FW_ERRORS = {
    1: "bad vector table ( not an application image )",
    2: "not a ChameleonUltra/Lite image ( no identity block or device name )",
    3: "unknown identity block layout",
    4: "built for the other device ( Ultra vs Lite )",
    5: "needs a newer bootloader than the one installed",
    6: "image size/CRC not stamped",
    7: "stamped size out of range or not the uploaded size",
    8: "CRC mismatch after write ( incomplete or corrupt image )",
}


def _ext_error_text(code: int) -> str:
    if code & 0xF0 == 0xA0 and (code & 0x0F) in FW_ERRORS:
        return f"bootloader rejected the image: {FW_ERRORS[code & 0x0F]}"
    return f"DFU extended error 0x{code:02x}"


def check_response(resp: bytes, opcode: int) -> bytes:
    """Validate a decoded control-point response, return its payload or raise."""
    if len(resp) < 3 or resp[0] != DfuOp.RESPONSE:
        raise DFUError(f"malformed DFU response: {resp.hex()}")
    if resp[1] != opcode:
        raise DFUTransferError(
            f"unexpected DFU response opcode 0x{resp[1]:02x} ( sent 0x{opcode:02x} )"
        )
    result = resp[2]
    if result == 0x01:
        return resp[3:]
    if result == 0x0B and len(resp) > 3:  # extended error
        raise DFURemoteError(_ext_error_text(resp[3]))
    raise DFURemoteError(f"DFU error: {DFU_RESULT.get(result, hex(result))}")


# --- SLIP (RFC 1055), serial transport only ----------------------------------
_SLIP_END = 0xC0
_SLIP_ESC = 0xDB
_SLIP_ESC_END = 0xDC
_SLIP_ESC_ESC = 0xDD


def slip_encode(data: bytes) -> bytes:
    out = bytearray()
    for b in data:
        if b == _SLIP_END:
            out += bytes((_SLIP_ESC, _SLIP_ESC_END))
        elif b == _SLIP_ESC:
            out += bytes((_SLIP_ESC, _SLIP_ESC_ESC))
        else:
            out.append(b)
    out.append(_SLIP_END)
    return bytes(out)


def slip_decode(data: bytes) -> bytes:
    out = bytearray()
    esc = False
    for b in data:
        if esc:
            if b == _SLIP_ESC_END:
                out.append(_SLIP_END)
            elif b == _SLIP_ESC_ESC:
                out.append(_SLIP_ESC)
            else:
                return b""  # protocol violation; drop frame
            esc = False
        elif b == _SLIP_ESC:
            esc = True
        elif b == _SLIP_END:
            break
        else:
            out.append(b)
    return bytes(out)


# --- transports --------------------------------------------------------------
class Transport:
    """Interface the SecureDFU controller drives."""

    def command(self, opcode: int, data: bytes = b"") -> bytes:
        """Send a control-point command, return its success payload or raise."""
        raise NotImplementedError

    def write_data(self, chunk: bytes) -> None:
        """Send one chunk of object data (no response expected)."""
        raise NotImplementedError

    def data_chunk_size(self) -> int:
        """Max bytes per write_data() call for this transport."""
        raise NotImplementedError

    def prepare(self) -> None:
        """Optional negotiation after connect / after SET_PRN."""

    def close(self) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _claim_exclusive(ser) -> None:
    """Best-effort kernel-enforced exclusive hold on the serial fd (POSIX).

    pyserial's own `exclusive=True` is just an flock(), which only keeps out
    *other pyserial/flock-aware* opens -- it does nothing against a plain
    open() from an unrelated process (ModemManager, brltty, etc.) probing the
    new ttyACM node mid-upload, which is the actual Linux-side cause of the
    "serial port lost" drop this transport retries around (see
    docs/flashing-and-bootloader.md). TIOCEXCL is different: once set, the
    kernel itself rejects any other process's open() of this fd's device
    node with EBUSY, enforced regardless of whether that process checks for
    it. No Windows/macOS equivalent is applied here -- Windows already opens
    COM ports exclusively by default, and the drop there is a separate
    enumeration-timing race (see wait_for_dfu_port's `settle`), not a
    port-stealing one. Soft-fails (old kernel, non-tty fd, sandboxed
    environment): the existing drop/retry path still covers whatever this
    doesn't catch."""
    if sys.platform.startswith("win"):
        return
    try:
        import fcntl
        import termios

        fcntl.ioctl(ser.fileno(), termios.TIOCEXCL)
    except Exception:
        pass


class SerialTransport(Transport):
    """Secure DFU over the bootloader's USB CDC ACM port (SLIP framing)."""

    def __init__(self, port: str, timeout: float = 20.0):
        import serial

        self.timeout = timeout
        self._chunk = None
        self.serial = serial.Serial(port=port, baudrate=115200, timeout=timeout)
        _claim_exclusive(self.serial)

    def _read_packet(self) -> bytes:
        # Bulk reads instead of one byte at a time: the response is only a
        # few bytes but at hundreds of writes per flash the per-byte syscall
        # overhead adds up.
        raw = bytearray()
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            b = self.serial.read(max(1, self.serial.in_waiting))
            if not b:
                continue
            raw += b
            end = raw.find(_SLIP_END, 1)
            if end != -1:
                return slip_decode(bytes(raw[: end + 1]))
        raise DFUError("timeout waiting for DFU response")

    def command(self, opcode: int, data: bytes = b"") -> bytes:
        # SerialException is an OSError. Windows raises it when the device
        # resets and the port vanishes mid-read, not a clean timeout.
        try:
            self.serial.reset_input_buffer()
            self.serial.write(slip_encode(bytes((opcode,)) + data))
            packet = self._read_packet()
        except OSError as e:
            raise DFUError(f"serial port lost: {e}") from e
        return check_response(packet, opcode)

    def write_data(self, chunk: bytes) -> None:
        try:
            self.serial.write(slip_encode(bytes((DfuOp.WRITE_OBJECT,)) + chunk))
        except OSError as e:
            raise DFUError(f"serial port lost: {e}") from e

    def data_chunk_size(self) -> int:
        if self._chunk is None:
            try:
                mtu = struct.unpack("<H", self.command(DfuOp.GET_SERIAL_MTU)[:2])[0]
            except DFUError:
                mtu = 2051
            if mtu == 0:
                mtu = 2051
            # SLIP worst case doubles every byte and one byte is the opcode.
            self._chunk = max(1, (mtu - 1) // 2 - 1)
        return self._chunk

    def prepare(self) -> None:
        self.data_chunk_size()  # negotiate serial MTU up front

    def close(self) -> None:
        try:
            self.serial.close()
        except Exception:
            pass


class BleTransport(Transport):
    """Secure DFU over the Nordic DFU service (0xFE59) using bleak.

    Commands + response notifications ride the Control Point characteristic;
    object data is written to the Packet characteristic with no response and no
    SLIP framing. Chunk size follows the ATT MTU. PRN is kept at 0 (final CRC
    only), so a small per-write delay paces the write-without-response stream.
    """

    def __init__(
        self,
        address: str = None,
        name: str = None,
        scan_timeout: float = 30.0,
        timeout: float = 20.0,
        chunk_delay: float = 0.005,
    ):
        try:
            import bleak  # noqa: F401
        except ImportError:
            raise DFUError("BLE DFU needs the 'bleak' package ( pip install bleak )")
        import asyncio
        import threading

        self._asyncio = asyncio
        self.timeout = timeout
        self.chunk_delay = chunk_delay
        self._client = None
        self._att_mtu = 23
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        self._notif_q = None  # created on the loop
        self._connect(address, name, scan_timeout)

    def _run(self, coro, timeout=None):
        fut = self._asyncio.run_coroutine_threadsafe(coro, self._loop)
        return fut.result(timeout if timeout is not None else self.timeout + 5)

    def _connect(self, address, name, scan_timeout):
        from bleak import BleakScanner, BleakClient

        async def _do():
            self._notif_q = self._asyncio.Queue()
            dev = None
            if address:
                dev = await BleakScanner.find_device_by_address(
                    address, timeout=scan_timeout
                )
            else:

                def _match(d, adv):
                    if name and (d.name or "") != name:
                        return False
                    uuids = [u.lower() for u in (adv.service_uuids or [])]
                    return DFU_SERVICE_UUID.lower() in uuids or "fe59" in uuids

                dev = await BleakScanner.find_device_by_filter(
                    _match, timeout=scan_timeout
                )
            if dev is None:
                raise DFUError(
                    "no BLE device advertising the DFU service ( 0xFE59 ) found"
                )
            client = BleakClient(dev)
            await client.connect()

            def _on_notify(_char, data):
                self._loop.call_soon_threadsafe(self._notif_q.put_nowait, bytes(data))

            await client.start_notify(DFU_CONTROL_UUID, _on_notify)
            self._client = client
            try:
                self._att_mtu = client.mtu_size or 23
            except Exception:
                self._att_mtu = 23

        self._run(_do(), timeout=scan_timeout + 15)

    def command(self, opcode: int, data: bytes = b"") -> bytes:
        async def _do():
            while not self._notif_q.empty():
                self._notif_q.get_nowait()
            await self._client.write_gatt_char(
                DFU_CONTROL_UUID, bytes((opcode,)) + data, response=True
            )
            resp = await self._asyncio.wait_for(self._notif_q.get(), self.timeout)
            return check_response(resp, opcode)

        return self._run(_do())

    def write_data(self, chunk: bytes) -> None:
        async def _do():
            await self._client.write_gatt_char(DFU_PACKET_UUID, chunk, response=False)
            if self.chunk_delay:
                await self._asyncio.sleep(self.chunk_delay)

        self._run(_do())

    def data_chunk_size(self) -> int:
        return max(1, self._att_mtu - 3)

    def close(self) -> None:
        try:
            if self._client is not None:
                self._run(self._client.disconnect(), timeout=10)
        except Exception:
            pass
        try:
            self._loop.call_soon_threadsafe(self._loop.stop)
        except Exception:
            pass


# --- controller --------------------------------------------------------------
class SecureDFU:
    """Transport-agnostic Nordic Secure DFU object state machine."""

    def __init__(self, transport: Transport, retries: int = 10):
        self.t = transport
        self.retries = retries

    def set_prn(self, prn: int = 0):
        self.t.command(DfuOp.SET_PRN, struct.pack("<H", prn))

    def select_object(self, obj_type: int):
        resp = self.t.command(DfuOp.SELECT_OBJECT, bytes((obj_type,)))
        max_size, offset, crc = struct.unpack("<III", resp[:12])
        return max_size, offset, crc

    def create_object(self, obj_type: int, size: int):
        self.t.command(
            DfuOp.CREATE_OBJECT, bytes((obj_type,)) + struct.pack("<I", size)
        )

    def calculate_checksum(self):
        resp = self.t.command(DfuOp.CALC_CHECKSUM)
        offset, crc = struct.unpack("<II", resp[:8])
        return offset, crc

    def execute(self):
        self.t.command(DfuOp.EXECUTE)

    def _stream(self, chunk: bytes, crc: int, offset: int) -> int:
        step = self.t.data_chunk_size()
        for i in range(0, len(chunk), step):
            part = chunk[i : i + step]
            self.t.write_data(part)
            offset += len(part)
            crc = zlib.crc32(part, crc) & 0xFFFFFFFF
        recv_offset, recv_crc = self.calculate_checksum()
        if recv_offset != offset:
            raise DFUTransferError(
                f"offset mismatch: expected {offset}, got {recv_offset}"
            )
        if recv_crc != crc:
            raise DFUTransferError(
                f"CRC mismatch: expected 0x{crc:08x}, got 0x{recv_crc:08x}"
            )
        return crc

    def flash_object(
        self, obj_type: int, data: bytes, progress=None, tolerate_reset: bool = False
    ):
        max_size, _, _ = self.select_object(obj_type)
        if max_size == 0:
            max_size = len(data) or 1
        offsets = list(range(0, len(data), max_size))
        crc = 0
        sent = 0
        for idx, offset in enumerate(offsets):
            window = data[offset : offset + max_size]
            is_final = tolerate_reset and idx == len(offsets) - 1
            crc_backup = crc
            for attempt in range(self.retries):
                self.create_object(obj_type, len(window))
                try:
                    crc = self._stream(window, crc, offset)
                except DFUTransferError as e:
                    print(f"  [dfu] resync at offset {offset} ( attempt {attempt + 1} ): {e}")
                    self.select_object(obj_type)  # resync
                    crc = crc_backup
                    continue
                try:
                    self.execute()
                except DFURemoteError:
                    # Device replied with an error (e.g. VerificationFailed) —
                    # a real rejection, never a reset. Always propagate.
                    raise
                except DFUError:
                    # No reply. On the last window that means the device
                    # activated and reset (expected for SD/BL), not a failure.
                    if is_final:
                        if progress:
                            progress(100)
                        return
                    raise
                break
            else:
                raise DFUError(f"unable to program object at offset {offset}")
            sent += len(window)
            if progress:
                progress(min(100, round(sent * 100 / len(data))))

    def flash(self, images, progress=None):
        """Flash one or more DFU images (each {'type','dat','bin'}), in order.

        Nordic requires the init packet (command object) before the firmware
        (data object) for every image. For SoftDevice/bootloader images the
        device activates and resets right after the final execute, so a missing
        ack on that last execute — after its CRC already validated — is treated
        as success rather than a failure.
        """
        if not images:
            raise DFUError("no firmware images in package")
        if len(images) > 1:
            kinds = " + ".join(i.get("type", "?") for i in images)
            raise DFUError(
                f"package has multiple images ( {kinds} ); the device resets after the "
                "softdevice/bootloader stage, so flash each stage as its own package "
                "with a reconnect in between ( e.g. the SD+BL zip, then the app zip )"
            )
        img = images[0]
        dat, bin_ = img.get("dat"), img.get("bin")
        if not dat or not bin_:
            raise DFUError(
                f"empty init packet or firmware for image '{img.get('type')}'"
            )
        self.set_prn(0)
        self.t.prepare()
        self.flash_object(OBJ_TYPE_COMMAND, dat)  # init packet
        self.flash_object(
            OBJ_TYPE_DATA, bin_, progress, tolerate_reset=True
        )  # firmware (device resets)


# --- serial device discovery -------------------------------------------------
def find_dfu_port():
    """Return the serial device path of a Chameleon in DFU mode, or None."""
    import serial.tools.list_ports as list_ports

    for p in list_ports.comports():
        if p.vid == DFU_VID and p.pid == DFU_PID:
            return p.device
    return None


def wait_for_dfu_port(timeout: float = 30.0, poll: float = 0.25, settle: float = 1.5):
    """Block until the DFU USB device enumerates; return its port path.

    `settle` covers a real but separate issue: the port can list (VID/PID
    visible to list_ports) before the host's CDC-ACM stack has finished
    binding underneath it, so opening immediately can fail oddly. 0.3s was
    too short on at least one real machine; 1.5s has been enough since.

    This is NOT the cause of the mid-upload "serial port lost" drop during
    `hw flash` (raw application). raw_app_write.c's 0xD0/0xD1/0xD2 opcodes
    bypassed nrf_dfu_req_handler and never pinged NRF_BL_DFU_INACTIVITY_TIMEOUT_MS
    (fixed: see raw_app_set_observer() in raw_app_write.c), but that fix alone
    did not stop the drop -- confirmed on hardware, same failure at the same
    point in the upload with the fix loaded. journalctl -k during a flash
    showed the real cause: repeated ~9-10s USB disconnect/reconnect cycles on
    the composite CDC+MSC device, which only stopped once the UF2 mass-storage
    interface had also enumerated -- the CDC port alone enumerating isn't
    enough for the link to be stable. See wait_for_uf2_drive().
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        port = find_dfu_port()
        if port:
            time.sleep(settle)
            return port
        time.sleep(poll)
    return None


def _uf2_drive_present_linux(vid: int, pid: int) -> bool:
    """Walk /sys/class/block/<name>/device up to the owning USB device node
    and check its idVendor/idProduct. Soft-fails on anything unexpected
    (different sysfs layout, permissions, sandboxed environment)."""
    try:
        names = os.listdir("/sys/class/block")
    except OSError:
        return False
    for name in names:
        try:
            path = os.path.realpath(f"/sys/class/block/{name}/device")
        except OSError:
            continue
        for _ in range(12):  # composite USB device nodes are a few levels up
            vid_path = os.path.join(path, "idVendor")
            pid_path = os.path.join(path, "idProduct")
            if os.path.isfile(vid_path) and os.path.isfile(pid_path):
                try:
                    with open(vid_path) as f:
                        found_vid = int(f.read().strip(), 16)
                    with open(pid_path) as f:
                        found_pid = int(f.read().strip(), 16)
                    if (found_vid, found_pid) == (vid, pid):
                        return True
                except (OSError, ValueError):
                    pass
                break
            parent = os.path.dirname(path)
            if parent == path:
                break
            path = parent
    return False


def _uf2_drive_present_windows(vid: int, pid: int) -> bool:
    """Ask WMI (via PowerShell) for a present disk drive whose PNP hardware
    ID carries this VID/PID, e.g. USB\\VID_1915&PID_521F&MI_xx\\.... Soft-fails
    (no powershell, timeout, parse error) rather than raising."""
    import subprocess

    needle = f"VID_{vid:04X}&PID_{pid:04X}"
    ps = (
        "(Get-CimInstance Win32_DiskDrive | "
        f"Where-Object {{ $_.PNPDeviceID -match '{needle}' }}).Count"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    out = result.stdout.strip()
    return out.isdigit() and int(out) > 0


def _uf2_drive_present_macos(vid: int, pid: int) -> bool:
    """Ask system_profiler for a present USB device with this VID/PID that
    also reports removable media (i.e. it's the MSC function, not the CDC
    one). Soft-fails (no system_profiler, timeout, parse error)."""
    import json
    import subprocess

    try:
        result = subprocess.run(
            ["system_profiler", "-json", "SPUSBDataType"],
            capture_output=True, text=True, timeout=5,
        )
        tree = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return False

    want_vid = f"0x{vid:04x}"
    want_pid = f"0x{pid:04x}"

    def walk(nodes):
        for node in nodes:
            node_vid = str(node.get("vendor_id", "")).split(" ")[0].lower()
            node_pid = str(node.get("product_id", "")).split(" ")[0].lower()
            if node_vid == want_vid and node_pid == want_pid and "Media" in node:
                return True
            if walk(node.get("_items", [])):
                return True
        return False

    return walk(tree.get("SPUSBDataType", []))


def find_uf2_drive(vid: int = DFU_VID, pid: int = DFU_PID) -> bool:
    """Return whether the bootloader's UF2 mass-storage interface has
    enumerated. We only need presence as a readiness signal, not a drive
    path -- nothing reads or mounts it, so the same bool-returning check
    works the same way across Linux, Windows and macOS."""
    if sys.platform.startswith("linux"):
        return _uf2_drive_present_linux(vid, pid)
    if sys.platform.startswith("win"):
        return _uf2_drive_present_windows(vid, pid)
    if sys.platform == "darwin":
        return _uf2_drive_present_macos(vid, pid)
    return False


def wait_for_uf2_drive(timeout: float = 10.0, poll: float = 0.5) -> bool:
    """Best-effort wait for the bootloader's UF2 mass-storage interface to
    enumerate alongside the CDC port (see wait_for_dfu_port's docstring for
    why). We only check it's present -- never read or mount it, the raw CDC
    protocol stays raw so it can still update the bootloader itself, which
    the UF2/MSC path cannot do. Returns False (not an error) on timeout or
    anything we can't determine; this is a readiness signal, not a hard
    gate, so the caller proceeds either way. Linux is a fast sysfs walk;
    Windows/macOS shell out to WMI/system_profiler, so poll defaults wider
    there to avoid hammering a subprocess spawn in a tight loop."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if find_uf2_drive():
            return True
        time.sleep(poll)
    return False


# --- transport factories -----------------------------------------------------
def serial_transport(port: str, timeout: float = 20.0) -> SerialTransport:
    return SerialTransport(port, timeout=timeout)


def ble_transport(
    address: str = None,
    name: str = None,
    scan_timeout: float = 30.0,
    timeout: float = 20.0,
) -> BleTransport:
    return BleTransport(
        address=address, name=name, scan_timeout=scan_timeout, timeout=timeout
    )


# --- package handling --------------------------------------------------------
# Flash SoftDevice/bootloader before the application, per Nordic ordering.
_IMAGE_ORDER = ["softdevice", "bootloader", "softdevice_bootloader", "application"]


def unpack_dfu_zip(path: str):
    """Return the DFU images in a Nordic package as a list of dicts.

    Each entry is {'type': <manifest key>, 'dat': <init packet>, 'bin': <image>}.
    Reads manifest.json so it works for any package type — application,
    bootloader, softdevice, or a combined softdevice_bootloader (the members are
    named after the image, e.g. bootloader.dat/.bin, not application.dat/.bin).
    """
    import json
    import zipfile

    with zipfile.ZipFile(path) as zf:
        names = set(zf.namelist())
        images = []
        if "manifest.json" in names:
            manifest = json.loads(zf.read("manifest.json")).get("manifest", {})
            keys = sorted(
                manifest.keys(),
                key=lambda k: _IMAGE_ORDER.index(k) if k in _IMAGE_ORDER else 99,
            )
            for k in keys:
                entry = manifest[k]
                if not isinstance(entry, dict):
                    continue
                dat_name = entry.get("dat_file")
                bin_name = entry.get("bin_file")
                if not dat_name or not bin_name:
                    continue
                images.append(
                    {"type": k, "dat": zf.read(dat_name), "bin": zf.read(bin_name)}
                )
        if not images and {"application.dat", "application.bin"} <= names:
            # legacy package with no manifest
            images.append(
                {
                    "type": "application",
                    "dat": zf.read("application.dat"),
                    "bin": zf.read("application.bin"),
                }
            )
        if not images:
            raise DFUError(
                "no DFU images found ( need manifest.json or application.dat/.bin )"
            )
        return images


def flash_package(images, transport: Transport, progress=None):
    """Run the full Secure DFU sequence for the given images over a transport."""
    SecureDFU(transport).flash(images, progress)


# --- raw app write (unsigned, no Secure DFU) ---------------------------------
# Bootloader opcodes outside Nordic's range; the app is written in place at
# APP_BASE and checked by CRC32 only.
RAW_OP_BEGIN = 0xD0
RAW_OP_WRITE = 0xD1
RAW_OP_COMMIT = 0xD2
RAW_COMMIT_MAGIC = 0x52415721  # "RAW!"
RAW_COMMIT_FORCE = 0x52415746  # "RAWF": bootloader skips the identity check

APP_BASE = 0x27000
APP_END = 0xB4000
RAW_PAGE_SIZE = 4096  # must match PAGE_SIZE in raw_app_write.c


def load_app_image(path: str) -> bytes:
    """Return the application image for APP_BASE from a .hex or .bin file."""
    if not path.lower().endswith(".hex"):
        with open(path, "rb") as f:
            data = f.read()
    else:
        mem = {}
        upper = 0
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line.startswith(":"):
                    continue
                raw = bytes.fromhex(line[1:])
                if sum(raw) & 0xFF:
                    raise DFUError("bad Intel HEX checksum")
                n, addr, typ = raw[0], (raw[1] << 8) | raw[2], raw[3]
                if typ == 4:
                    upper = ((raw[4] << 8) | raw[5]) << 16
                elif typ == 2:
                    upper = ((raw[4] << 8) | raw[5]) << 4
                elif typ == 0:
                    for i, b in enumerate(raw[4 : 4 + n]):
                        a = upper + addr + i
                        if a < 0x100000:  # skip UICR
                            mem[a] = b
        if not mem:
            raise DFUError("no flash data in the hex file")
        lo, hi = min(mem), max(mem) + 1
        if lo != APP_BASE:
            raise DFUError(
                f"hex starts at 0x{lo:X}, expected 0x{APP_BASE:X} ( not an application hex )"
            )
        data = bytes(mem.get(APP_BASE + i, 0xFF) for i in range(hi - APP_BASE))
    if not data:
        raise DFUError("empty image")
    if APP_BASE + len(data) > APP_END:
        raise DFUError(
            f"image is {len(data):,} bytes, limit is {APP_END - APP_BASE:,} ( 0x{APP_END:X} )"
        )
    _check_vector_table(data)
    return data + b"\xff" * (-len(data) % 4)


# App identity block (firmware/common/fw_ident.h, firmware/tools/fwident.py):
# 64 bytes at APP_BASE + 0x200, size/CRC stamped by the build. The bootloader
# runs the same checks again on what actually landed in flash.
APP_INFO_OFF = 0x200
APP_INFO_MAGIC = 0x4E495041
DEVICE_NAMES = {0: "Ultra", 1: "Lite"}


def marker_device(data: bytes):
    """fw_marker_device() in firmware/common/fw_ident.h: the board an image
    without an identity block (RRG, stock, older Phreakbyte) was built for,
    from DEVICE_NAME_STR as its own string or folded into the hw_connect.c
    product string. Returns 0/1, None (no marker) or "both"."""
    if b": hw_v" not in data or b", fw_v" not in data:
        return None
    found = {dev for dev, name in DEVICE_MARKERS.items()
             if name + b"\0" in data or name + b": hw_v" in data}
    if not found:
        return None
    return found.pop() if len(found) == 1 else "both"


DEVICE_MARKERS = {0: b"ChameleonUltra", 1: b"ChameleonLite"}


def _check_marker(data: bytes, device, what: str) -> dict:
    dev = marker_device(data)
    if dev is None:
        raise DFUError(f"not a ChameleonUltra/Lite {what}: no identity block or device name")
    if dev == "both":
        raise DFUError(f"{what} names both Ultra and Lite")
    if device is not None and dev != device:
        raise DFUError(f"{what} is built for {DEVICE_NAMES.get(dev, dev)}, "
                       f"connected device is {DEVICE_NAMES.get(device, device)}")
    return {"device": dev, "stamped": False}


def check_app_identity(data: bytes, device: int = None) -> dict:
    """Refuse an app image the bootloader would reject. A Phreakbyte identity
    block is checked in full (device, stamp, CRC); without one (RRG, stock,
    older Phreakbyte) the device name must match. `device` is the connected
    board's model (0 Ultra, 1 Lite) when known."""
    if len(data) < APP_INFO_OFF + 64:
        raise DFUError("image too small to be an application")
    (magic, layout, size, version, dev, _, bl_min, _, bl_feat, isize, icrc) = struct.unpack_from(
        "<IHHIB3sHHIII", data, APP_INFO_OFF)
    if magic != APP_INFO_MAGIC:
        return _check_marker(data, device, "application")
    if layout != 1 or size != 64:
        raise DFUError(f"unknown app identity layout {layout}")
    if device is not None and dev != device:
        raise DFUError(f"image is built for {DEVICE_NAMES.get(dev, dev)}, "
                       f"connected device is {DEVICE_NAMES.get(device, device)}")
    if isize == 0xFFFFFFFF or icrc == 0xFFFFFFFF:
        raise DFUError("image size/CRC not stamped ( build with firmware/build.sh )")
    if not isize <= len(data) <= isize + 3:   # raw upload pads to 4 bytes
        raise DFUError(f"stamped size {isize} does not match the image ( {len(data)} bytes )")
    crc = zlib.crc32(data[:APP_INFO_OFF + 28] + b"\0\0\0\0" + data[APP_INFO_OFF + 32:isize]) & 0xFFFFFFFF
    if crc != icrc:
        raise DFUError("image CRC does not match its stamp ( modified or corrupt )")
    return {"device": dev, "version": version, "bl_layout_min": bl_min, "bl_features": bl_feat,
            "stamped": True}


BL_BASE = 0xF3000
BL_END = 0xFE000
BL_INFO_OFF = 0xAFC0
BL_INFO_MAGIC = 0x4E494C42


def check_bl_vectors(data: bytes):
    """Vector table of an image linked at 0xF3000; not skipped by --force."""
    if len(data) < 8:
        raise DFUError("image too small to be a bootloader")
    sp, rv = struct.unpack_from("<II", data)
    if not (0x20000000 <= sp <= 0x20040000 and rv & 1 and BL_BASE <= (rv & ~1) < BL_END):
        raise DFUError("bad vector table ( not a bootloader linked for 0xF3000 )")


def check_bl_identity(data: bytes, device: int = None) -> dict:
    """Same checks the app runs before it writes 0xF3000
    (firmware/application/src/utils/blstage.c verify_identity)."""
    check_bl_vectors(data)
    has_info = (len(data) >= BL_INFO_OFF + 64
                and struct.unpack_from("<I", data, BL_INFO_OFF)[0] == BL_INFO_MAGIC
                and struct.unpack_from("<H", data, BL_INFO_OFF + 4)[0] >= 2)
    if not has_info:
        return _check_marker(data, device, "bootloader")
    _, layout, size, version, feat = struct.unpack_from("<IHHII", data, BL_INFO_OFF)
    dev = data[BL_INFO_OFF + 44]
    if size != 64:
        raise DFUError(f"bootloader identity block size {size}, expected 64")
    if not feat & (1 << 1):
        raise DFUError("bootloader lacks the CDC DFU feature the app needs")
    if device is not None and dev != device:
        raise DFUError(f"bootloader is built for {DEVICE_NAMES.get(dev, dev)}, "
                       f"connected device is {DEVICE_NAMES.get(device, device)}")
    return {"device": dev, "version": version, "stamped": True}


def _check_vector_table(data: bytes):
    """Refuse images whose Cortex-M4 vector table cannot be an app for APP_BASE.

    The raw path has no signature/hash, so this is the only guard against
    flashing a bootloader, a wrongly linked .bin or an erased/empty image.
    """
    if len(data) < 8:
        raise DFUError("image too small to hold a vector table")
    sp, reset = struct.unpack("<II", data[:8])
    if not 0x20000000 < sp <= 0x20040000:
        raise DFUError(f"initial SP 0x{sp:08X} is not in RAM ( not an application image )")
    if not reset & 1 or not APP_BASE <= (reset & ~1) < APP_BASE + len(data):
        raise DFUError(
            f"reset vector 0x{reset:08X} is not inside the image at 0x{APP_BASE:X} "
            "( wrong link address? )"
        )


def raw_flash_app(transport: Transport, data: bytes, progress=None, force=False):
    """Write `data` to APP_BASE over the serial DFU port, verified by CRC32.
    force: the bootloader skips its identity check (CRC32 still applies)."""
    crc = zlib.crc32(data) & 0xFFFFFFFF
    transport.prepare()
    # Use the real negotiated MTU, not a fixed guess: raw_app_write.c accepts
    # any length as long as a single WRITE doesn't cross a page boundary, so
    # the only cap we need here is the transport's own chunk size.
    limit = transport.data_chunk_size() - 5  # opcode + offset
    limit -= limit & 3  # raw_app_write requires 4-byte-aligned writes
    try:
        transport.command(RAW_OP_BEGIN, struct.pack("<II", len(data), crc))
    except DFURemoteError as e:
        raise DFUError(
            f"{e}; this bootloader has no raw write, use a DFU .zip or the UF2 drive"
        ) from e
    off = 0
    while off < len(data):
        room = RAW_PAGE_SIZE - (off % RAW_PAGE_SIZE)
        n = min(limit, room, len(data) - off)
        part = data[off : off + n]
        transport.command(RAW_OP_WRITE, struct.pack("<I", off) + part)
        off += n
        if progress:
            progress(min(100, off * 100 // len(data)))
    try:
        transport.command(RAW_OP_COMMIT, struct.pack("<I", RAW_COMMIT_FORCE if force else RAW_COMMIT_MAGIC))
    except DFURemoteError:
        raise
    except DFUError:
        pass  # device resets without replying
    if progress:
        progress(100)
