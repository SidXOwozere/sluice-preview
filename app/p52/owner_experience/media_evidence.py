"""Bounded, offline video measurements. Only fixed numeric fields cross the local boundary."""
from fractions import Fraction
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from . import native_sandbox
from .extension_planning import _binary
from .native_verification import workspace


DEMUXERS = {'.mp4': 'mov', '.mov': 'mov', '.webm': 'matroska', '.mkv': 'matroska',
            '.png': 'png_pipe', '.jpg': 'jpeg_pipe', '.jpeg': 'jpeg_pipe'}
SUPPORTED_SUFFIXES = frozenset(DEMUXERS)
MAX_BYTES = 4 * 1024**2
MAX_FRAMES = 120
WIDTH, HEIGHT = 32, 18
CUT_PERCENT = 20
FRAME_BYTES = WIDTH * HEIGHT * 3
MAX_PIXELS = 4096 * 2160


def _integer(value):
    text = str(value)
    if not re.fullmatch(r'-?[0-9]{1,15}', text):
        raise ValueError('Invalid numerical probe field.')
    return int(text)


def _ratio(value):
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,10}/[1-9][0-9]{0,9}', value):
        ratio = Fraction(value)
        if ratio > 0:
            return ratio
    return None


def _timing(document, still_image=False):
    stream, = document['streams']
    width, height = _integer(stream['width']), _integer(stream['height'])
    if min(width, height) <= 0 or width * height > MAX_PIXELS:
        raise ValueError('Unsupported stream geometry.')
    numbers = dict(width=width, height=height, maximum_sample_frames=MAX_FRAMES)
    if still_image:
        # Image demuxers assign a playback rate even to a standalone still.
        numbers['still_image_input'] = 1
        return numbers
    rate = _ratio(stream.get('avg_frame_rate'))
    if rate:
        numbers.update(average_fps_numerator=rate.numerator, average_fps_denominator=rate.denominator)
    if stream.get('nb_frames') not in (None, 'N/A'):
        declared = _integer(stream['nb_frames'])
        if declared >= 0:
            numbers['container_reported_frames'] = declared
    time_base = _ratio(stream.get('time_base'))
    frames = document.get('frames', [])[:MAX_FRAMES]
    numbers['presentation_frames_examined'] = len(frames)
    if not time_base or not frames:
        return numbers
    stamps = [None if 'best_effort_timestamp' not in frame else
              round(_integer(frame['best_effort_timestamp']) * time_base * 1000000) for frame in frames]
    if any(abs(t) > 10**15 for t in stamps if t is not None):
        raise ValueError('Unsupported stream time range.')
    numbers['frames_with_presentation_time'] = sum(t is not None for t in stamps)
    intervals = [b - a for a, b in zip(stamps, stamps[1:]) if a is not None and b is not None]
    if stamps[0] is not None:
        numbers['first_presentation_time_us'] = stamps[0]
    if stamps[-1] is not None:
        numbers['last_sampled_presentation_time_us'] = stamps[-1]
    if intervals:
        numbers.update(adjacent_timestamps_checked=len(intervals), minimum_interval_us=min(intervals),
                       maximum_interval_us=max(intervals), nonincreasing_intervals=sum(t <= 0 for t in intervals))
        if rate:
            expected = Fraction(1000000, 1) / rate
            numbers['intervals_over_1ms_from_average_cadence'] = sum(abs(t - expected) > 1000 for t in intervals)
    return numbers


def _samples(data):
    if not data or len(data) % FRAME_BYTES or len(data) > MAX_FRAMES * FRAME_BYTES:
        raise ValueError('Incomplete bounded frame sample.')
    frames = [data[i:i + FRAME_BYTES] for i in range(0, len(data), FRAME_BYTES)]
    hashes = [native_sandbox.hash_bytes(frame) for frame in frames]
    cuts = []
    largest_difference = 0
    largest_index = None
    for index, (first, second) in enumerate(zip(frames, frames[1:]), 1):
        difference = sum(abs(a - b) for a, b in zip(first, second))
        if difference > largest_difference:
            largest_difference, largest_index = difference, index
        if difference * 100 >= CUT_PERCENT * 255 * FRAME_BYTES:
            cuts.append(index)
    numbers = dict(thumbnail_width=WIDTH, thumbnail_height=HEIGHT, decoded_thumbnail_frames=len(frames),
                   distinct_thumbnail_frames=len(set(hashes)), mean_rgb_change_threshold_percent=CUT_PERCENT,
                   estimated_cut_frame_indices_zero_based=cuts)
    if largest_index is not None:
        numbers.update(largest_change_frame_index_zero_based=largest_index,
                       largest_mean_rgb_change_percent=round(100 * largest_difference / (255 * FRAME_BYTES), 3))
    return numbers, hashes


def inspect_media(name, raw):
    """Return (numeric projection, retained local receipt) for a single admitted asset."""
    suffix = Path(name).suffix.lower()
    receipt = dict(status='unsupported', checks=[])
    if suffix not in SUPPORTED_SUFFIXES or not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
        receipt['reason'] = 'Unsupported input type or byte length.'
        return {}, receipt
    receipt['input_sha256'] = native_sandbox.hash_bytes(raw)
    ffprobe, ffmpeg = _binary('ffprobe'), _binary('ffmpeg')
    if not (ffprobe and ffmpeg and Path(native_sandbox.SANDBOX).is_file()):
        receipt.update(status='blocked', reason='Required offline media tools are unavailable.')
        return {}, receipt
    # Never pass the supplied name to a command, path join, or filtergraph.
    input_name = 'input' + suffix
    options = ['-v', 'error', '-max_alloc', str(64 * 1024**2), '-threads', '1',
               '-max_pixels', str(MAX_PIXELS), '-protocol_whitelist', 'file', '-f', DEMUXERS[suffix]]
    if DEMUXERS[suffix] == 'mov':
        options += ['-enable_drefs', '0', '-use_absolute_path', '0']
    try:
        with TemporaryDirectory(prefix='aa-local-media-') as folder:
            work = workspace(Path(folder).resolve(), 'probe', {input_name: raw})

            def check(command, capture=False):
                reading = native_sandbox.run(work, command, timeout=8, capture_output=capture)
                # Diagnostics and stream metadata may include arbitrary input text.
                receipt['checks'].append({k: reading[k] for k in (
                    'command', 'exit_code', 'termination', 'duration_seconds', 'policy_sha256', 'output_sha256', 'output_bytes')})
                if reading['exit_code'] or reading['termination']:
                    raise ValueError('An offline media check did not complete.')
                return reading.get('_captured_output')

            entries = 'stream=width,height,avg_frame_rate,time_base,nb_frames:frame=best_effort_timestamp'
            output = check([ffprobe, *options, '-select_streams', 'v:0', '-read_intervals', f'%+#{MAX_FRAMES}',
                            '-show_entries', entries, '-of', 'json', input_name], capture=True)
            numbers = _timing(json.loads(output), still_image=DEMUXERS[suffix] in ('png_pipe', 'jpeg_pipe'))
            check([ffmpeg, '-nostdin', *options, '-noautorotate', '-i', input_name, '-map', '0:v:0', '-an', '-sn', '-dn',
                   '-filter_threads', '1', '-vf', f'scale={WIDTH}:{HEIGHT}:flags=area,format=rgb24',
                   '-fps_mode', 'passthrough', '-frames:v', str(MAX_FRAMES), '-threads', '1',
                   '-f', 'rawvideo', 'samples.rgb'])
            samples = native_sandbox.read_regular(work / 'source/samples.rgb', MAX_FRAMES * FRAME_BYTES)
            metrics, hashes = _samples(samples)
            numbers.update(metrics)
            receipt.update(status='completed', measurements=numbers, ordered_thumbnail_sha256=hashes,
                           scope='First video stream. Timing covers adjacent probed frames. '
                                 'Cut estimates use mean absolute RGB change in consecutive downsampled frames.')
            return numbers, receipt
    except (OSError, ValueError, TypeError, KeyError, ArithmeticError):
        receipt.update(status='failed', reason='The bounded offline decode or numeric projection did not complete.')
        return {}, receipt
