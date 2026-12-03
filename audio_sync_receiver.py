import socket
import sounddevice as sd
import numpy as np
import threading
import time
import json
import av
import os
import urllib.parse
from collections import deque

UDP_PORT = 5005
SMB_PREFIX = "smb://192.168.0.105/"
LOCAL_PREFIX = "F:\\"
SAMPLE_RATE = 48000
CHANNELS = 2
BLOCK_SIZE = 1024
MAX_BUFFER_SAMPLES = SAMPLE_RATE
SEEK_THRESHOLD_MS = 2000
AUDIO_LEAD_MS = 300   # компенсация задержки: звук стартует на столько мс впереди позиции ТВ

state_lock = threading.Lock()
current_file = None
tv_position_ms = 0
tv_state = "IDLE"
current_atrack = 0

playback_lock = threading.Lock()
decoder_start_pos_ms = 0
samples_output = 0

audio_buffer = deque()
audio_buffer_count = 0
audio_buffer_lock = threading.Lock()

file_changed = threading.Event()
resync_requested = threading.Event()
resync_target_ms = 0
stop_event = threading.Event()


def smb_to_local(smb):
    if not smb: return None
    if smb.startswith(SMB_PREFIX):
        rest = smb[len(SMB_PREFIX):]
        # URL-decode для русских имён
        rest = urllib.parse.unquote(rest)
        return LOCAL_PREFIX + rest.replace('/', '\\')
    return None


def buffer_push(arr):
    global audio_buffer_count
    with audio_buffer_lock:
        audio_buffer.append(arr)
        audio_buffer_count += arr.shape[0]


def buffer_clear():
    global audio_buffer_count
    with audio_buffer_lock:
        audio_buffer.clear()
        audio_buffer_count = 0


def buffer_count():
    with audio_buffer_lock:
        return audio_buffer_count


def buffer_pull(n):
    global audio_buffer_count
    result, got = [], 0
    with audio_buffer_lock:
        while got < n and audio_buffer:
            block = audio_buffer[0]
            if block.shape[0] <= n - got:
                result.append(block); got += block.shape[0]
                audio_buffer.popleft()
            else:
                take = n - got
                result.append(block[:take])
                audio_buffer[0] = block[take:]
                got += take
        audio_buffer_count -= got
    if not result: return None
    return result[0] if len(result) == 1 else np.concatenate(result, axis=0)


def get_playback_pos_ms():
    with playback_lock:
        return decoder_start_pos_ms + int(samples_output * 1000 / SAMPLE_RATE)


def udp_thread():
    global current_file, tv_position_ms, tv_state, resync_target_ms, current_atrack
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('0.0.0.0', UDP_PORT))
    sock.settimeout(0.5)
    print(f"[UDP] Слушаю порт {UDP_PORT} (компенсация {AUDIO_LEAD_MS}ms)")
    while not stop_event.is_set():
        try:
            data, _ = sock.recvfrom(65536)
            msg = json.loads(data.decode('utf-8'))
            local = smb_to_local(msg.get('file', ''))
            pos = msg.get('pos', 0)
            st = msg.get('state', 'IDLE')
            atrack = msg.get('atrack', -1)

            with state_lock:
                prev_file = current_file
                prev_state = tv_state
                prev_atrack = current_atrack
                current_file = local
                tv_position_ms = pos
                tv_state = st
                if atrack >= 0:
                    current_atrack = atrack

            if local != prev_file:
                buffer_clear()
                file_changed.set()
                resync_requested.clear()
                print(f"[SYNC] file: {local} @ {pos}ms {st}")
                continue

            if current_atrack != prev_atrack:
                buffer_clear()
                file_changed.set()
                print(f"[SYNC] audio track {prev_atrack} -> {current_atrack}")
                continue

            if prev_state != st:
                print(f"[SYNC] state: {prev_state} -> {st} @ {pos}ms")
                if st != "PLAY":
                    buffer_clear()
                elif st == "PLAY" and prev_state == "PAUSE":
                    # После снятия паузы — принудительный resync
                    resync_target_ms = pos
                    resync_requested.set()
                    buffer_clear()
            
            if st == "PLAY":
                # Сравниваем с учётом компенсации
                expected = pos + AUDIO_LEAD_MS
                actual = get_playback_pos_ms()
                drift = expected - actual
                if abs(drift) > SEEK_THRESHOLD_MS:
                    print(f"[SYNC] drift {drift}ms, resync")
                    resync_target_ms = pos
                    resync_requested.set()
                    buffer_clear()
        except socket.timeout:
            continue
        except Exception as e:
            print(f"[UDP] error: {e}")
    sock.close()


def do_seek_to_target(container, stream, resampler, target_ms):
    container.seek(target_ms * 1000, backward=True)
    decoder = container.decode(stream)
    first_pts_ms = target_ms
    first_arrays = []
    while True:
        frame = next(decoder)
        if frame.pts is None:
            continue
        pts_ms = int(frame.pts * stream.time_base * 1000)
        if pts_ms >= target_ms:
            first_pts_ms = pts_ms
            resampled = resampler.resample(frame)
            if not isinstance(resampled, list):
                resampled = [resampled] if resampled else []
            for output_frame in resampled:
                arr = output_frame.to_ndarray()
                if arr.ndim == 2: arr = arr.T
                arr = np.clip(arr, -1.0, 1.0).astype(np.float32)
                if arr.shape[0] > 0:
                    first_arrays.append(arr)
            break
    return decoder, first_arrays, first_pts_ms


def decoder_thread():
    global decoder_start_pos_ms, samples_output, resync_target_ms

    container = None
    stream = None
    resampler = None
    decoder = None
    current_path = None
    current_atrack_local = -1

    while not stop_event.is_set():
        with state_lock:
            path = current_file
            target_ms = tv_position_ms
            st = tv_state
            atrack = current_atrack

        if path != current_path or atrack != current_atrack_local:
            if container:
                try: container.close()
                except: pass
                container = None
            current_path = None
            decoder = None

            if not path or not os.path.exists(path):
                if path:
                    print(f"[DEC] not found: {path}")
                current_atrack_local = -1
                time.sleep(0.3)
                continue

            # Применяем компенсацию при первичном открытии
            seek_ms = max(0, target_ms + AUDIO_LEAD_MS)

            print(f"[DEC] opening {path} @ {seek_ms}ms (lead {AUDIO_LEAD_MS})")
            try:
                container = av.open(path)
                audio_streams = container.streams.audio
                if atrack < 0 or atrack >= len(audio_streams):
                    print(f"[DEC] atrack {atrack} out of range ({len(audio_streams)} streams), using 0")
                    atrack = 0
                stream = audio_streams[atrack]
                resampler = av.AudioResampler(format='fltp', layout='stereo', rate=SAMPLE_RATE)
                decoder, first_arrays, first_pts_ms = do_seek_to_target(
                    container, stream, resampler, seek_ms)

                buffer_clear()
                with playback_lock:
                    decoder_start_pos_ms = first_pts_ms
                    samples_output = 0
                for arr in first_arrays:
                    buffer_push(arr)

                current_path = path
                current_atrack_local = atrack
                file_changed.clear()
                print(f"[DEC] ready @ {first_pts_ms}ms atrack={atrack}")
            except Exception as e:
                print(f"[DEC] open error: {e}")
                if container:
                    try: container.close()
                    except: pass
                    container = None
                current_path = None
                current_atrack_local = -1
                time.sleep(0.5)
            continue

        if resync_requested.is_set():
            resync_requested.clear()
            target = resync_target_ms + AUDIO_LEAD_MS
            print(f"[DEC] in-place seek to {target}ms")
            try:
                decoder, first_arrays, first_pts_ms = do_seek_to_target(
                    container, stream, resampler, target)
                buffer_clear()
                with playback_lock:
                    decoder_start_pos_ms = first_pts_ms
                    samples_output = 0
                for arr in first_arrays:
                    buffer_push(arr)
                print(f"[DEC] resynced @ {first_pts_ms}ms")
            except Exception as e:
                print(f"[DEC] resync error: {e}, full reopen")
                if container:
                    try: container.close()
                    except: pass
                    container = None
                current_path = None
                current_atrack_local = -1
            continue

        if st != "PLAY":
            time.sleep(0.05)
            continue

        while buffer_count() >= MAX_BUFFER_SAMPLES and not stop_event.is_set():
            time.sleep(0.02)
            with state_lock:
                if tv_state != "PLAY": break
                if current_file != current_path: break
                if current_atrack != current_atrack_local: break
            if resync_requested.is_set(): break

        try:
            frame = next(decoder)
        except StopIteration:
            print("[DEC] EOF")
            try:
                if container:
                    container.close()
            except Exception:
                pass
            container = None
            current_path = None
            time.sleep(0.2)
            continue
        except Exception as e:
            print(f"[DEC] decode error: {e}")
            try:
                if container:
                    container.close()
            except Exception:
                pass
            container = None
            current_path = None
            time.sleep(0.2)
            continue

        try:
            resampled = resampler.resample(frame)
            if not isinstance(resampled, list):
                resampled = [resampled] if resampled else []
            for r in resampled:
                arr = r.to_ndarray()
                if arr.ndim == 2: arr = arr.T
                arr = np.clip(arr, -1.0, 1.0).astype(np.float32)
                buffer_push(arr)
        except Exception as e:
            print(f"[DEC] process error: {e}")

    if container:
        try: container.close()
        except: pass


def audio_callback(outdata, frames, time_info, status):
    global samples_output
    with state_lock:
        st = tv_state
    if st != "PLAY":
        # Playback clock must stop while paused/idle; otherwise resume drift grows
        # for the entire time the TV is paused.
        outdata.fill(0)
        return

    block = buffer_pull(frames)
    if block is None or len(block) == 0:
        outdata.fill(0)
    else:
        n = min(len(block), frames)
        outdata[:n] = block[:n]
        if n < frames:
            outdata[n:] = 0

    with playback_lock:
        samples_output += frames


def main():
    print("=== Audio Sync Receiver v7 ===")
    print(f"Маппинг: {SMB_PREFIX}* -> {LOCAL_PREFIX}*")
    print(f"Компенсация задержки: {AUDIO_LEAD_MS}ms")

    threading.Thread(target=udp_thread, daemon=True).start()
    threading.Thread(target=decoder_thread, daemon=True).start()

    try:
        with sd.OutputStream(samplerate=SAMPLE_RATE, channels=CHANNELS,
                             dtype='float32', blocksize=BLOCK_SIZE,
                             callback=audio_callback):
            print("[Audio] запущено, Ctrl+C для остановки")
            while not stop_event.is_set():
                time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nОстановка...")
    finally:
        stop_event.set()
        time.sleep(0.5)


if __name__ == "__main__":
    main()