rule Win32_Keylogger_API_Imports
{
    meta:
        description = "Detects suspicious combinations of Windows keyboard hooking and window-tracking APIs"
        author = "BlueTeam-Detection-Engine"
        mitre = "T1056.001"
        severity = "HIGH"

    strings:
        $hook1 = "SetWindowsHookExA" ascii wide
        $hook2 = "SetWindowsHookExW" ascii wide
        $async1 = "GetAsyncKeyState" ascii wide
        $keystate = "GetKeyState" ascii wide
        $raw1 = "RegisterRawInputDevices" ascii wide
        $raw2 = "GetRawInputData" ascii wide
        $fg = "GetForegroundWindow" ascii wide
        $vk = "MapVirtualKey" ascii wide

    condition:
        (any of ($hook*) and ($fg or $vk)) or
        ($async1 and $fg and ($vk or $keystate)) or
        (all of ($raw*) and $fg)
}

rule Python_Keylogger_Libraries
{
    meta:
        description = "Detects Python-based keylogging libraries or raw ctypes keyboard hook setups"
        author = "BlueTeam-Detection-Engine"
        mitre = "T1056.001"
        severity = "HIGH"

    strings:
        $pynput = "pynput.keyboard" ascii wide
        $kbd_hook = "keyboard.on_press" ascii wide
        $kbd_hook2 = "keyboard.hook" ascii wide
        $wh_kbd = "WH_KEYBOARD_LL" ascii wide
        $ctypes_hook = "SetWindowsHookEx" ascii wide

    condition:
        any of ($pynput, $kbd_hook, $kbd_hook2) or ($wh_kbd and $ctypes_hook)
}