"""Detect the first-run GPU gate that can make the game exit before a window."""

# The game exits with code 0 in about 15 seconds on the first run on a hybrid-GPU laptop
# when it launches on the integrated GPU. A minute is enough for a slow first launch.
QUIET_EXIT_SECONDS = 60


def quiet_exit_note(result, process_seconds):
    """Return a troubleshooting note when the game exits cleanly before showing a window, else None.

    process_seconds is the lifetime of the game process, not the launcher's total wall time:
    pre-launch work such as the memory reservation can be much slower than the game itself.
    The launcher can see a clean exit, no window and no exception, but it cannot know why the game
    exited; the note is a hint, not a diagnosis. The stock executable can behave the same way.
    """
    if not result.get('launched') or result.get('timed_out') or result.get('stopped_for_RAM'):
        return None
    if result.get('exit_code_hex') != '0x00000000':
        return None
    if result.get('exceptions') or result.get('windows'):
        return None
    if process_seconds is None or process_seconds >= QUIET_EXIT_SECONDS:
        return None
    return ('The game exited with code 0 before showing a window. On a hybrid-GPU laptop this is often the '
            'first-run GPU gate: the game launches on the integrated GPU and closes. Set the GPU preference '
            'for the custom executable FalloutNV_src.exe (Windows Settings > System > Display > Graphics, add '
            'the full path to FalloutNV_src.exe, High performance; or HKCU\\Software\\Microsoft\\DirectX\\'
            'UserGpuPreferences, where the value name is the full path to FalloutNV_src.exe and the data is '
            'GpuPreference=2;). Make sure FalloutPrefs.ini has a valid sD3DDevice for the selected GPU; if '
            'the preferences are missing, starting the original launcher once can initialize them. If the '
            'original exe behaves the same, this is the game\'s first-run gate, not the custom build.')
