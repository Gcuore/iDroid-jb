// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.view.InputDevice;
import android.view.KeyEvent;

import java.util.HashSet;
import java.util.Set;

/**
 * Translates Android hardware keyboard KeyEvents into USB HID Keyboard (page 0x07) events for
 * iOS / iPadOS. Maps Search/Assist to Command (LGUI) and Language Switch / Zenkaku-Hankaku to
 * iOS's native Ctrl+Space input-source toggle, while tracking pressed keys so focus loss
 * releases every held key cleanly.
 */
final class IosKeyboard {
    private static final int KEYCODE_LANGUAGE_SWITCH = 204;
    private static final int KEYCODE_ZENKAKU_HANKAKU = 211;

    private final Set<Integer> pressedUsages = new HashSet<>();
    private PanelLink link;

    void setLink(PanelLink link) {
        if (this.link != link) {
            releaseAll();
            this.link = link;
        }
    }

    /** True when the KeyEvent comes from a physical alphabetic keyboard (not virtual/system keys). */
    static boolean isHardwareKeyboardEvent(KeyEvent e) {
        if (e == null) return false;
        if ((e.getSource() & InputDevice.SOURCE_KEYBOARD) == 0) return false;
        InputDevice dev = e.getDevice();
        if (dev == null || dev.isVirtual()
                || dev.getKeyboardType() != InputDevice.KEYBOARD_TYPE_ALPHABETIC) {
            return false;
        }
        switch (e.getKeyCode()) {
            case KeyEvent.KEYCODE_VOLUME_UP:
            case KeyEvent.KEYCODE_VOLUME_DOWN:
            case KeyEvent.KEYCODE_VOLUME_MUTE:
            case KeyEvent.KEYCODE_POWER:
            case KeyEvent.KEYCODE_HEADSETHOOK:
            case KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE:
            case KeyEvent.KEYCODE_MEDIA_PLAY:
            case KeyEvent.KEYCODE_MEDIA_PAUSE:
            case KeyEvent.KEYCODE_MEDIA_NEXT:
            case KeyEvent.KEYCODE_MEDIA_PREVIOUS:
            case KeyEvent.KEYCODE_HOME:
            case KeyEvent.KEYCODE_APP_SWITCH:
            case KeyEvent.KEYCODE_BACK:
                return false;
            default:
                return true;
        }
    }

    boolean handleKeyEvent(KeyEvent e) {
        if (link == null || !isHardwareKeyboardEvent(e)) return false;
        int action = e.getAction();
        if (action != KeyEvent.ACTION_DOWN && action != KeyEvent.ACTION_UP) return false;
        boolean down = action == KeyEvent.ACTION_DOWN;
        int code = e.getKeyCode();

        // Language switch / Zenkaku-Hankaku: trigger iOS's native Ctrl+Space input-method switch.
        if (code == KEYCODE_LANGUAGE_SWITCH || code == KEYCODE_ZENKAKU_HANKAKU) {
            if (down && e.getRepeatCount() == 0) {
                boolean ctrlAlreadyHeld = pressedUsages.contains(MacKeyMap.HID_LCTRL)
                        || pressedUsages.contains(MacKeyMap.HID_RCTRL);
                if (!ctrlAlreadyHeld) link.hidKey(PanelLink.PAGE_KEYBOARD, MacKeyMap.HID_LCTRL, true);
                link.hidKey(PanelLink.PAGE_KEYBOARD, MacKeyMap.HID_SPACE, true);
                link.hidKey(PanelLink.PAGE_KEYBOARD, MacKeyMap.HID_SPACE, false);
                if (!ctrlAlreadyHeld) link.hidKey(PanelLink.PAGE_KEYBOARD, MacKeyMap.HID_LCTRL, false);
            }
            return true;
        }

        int usage = mapToHid(code, e.getScanCode());
        if (usage == 0) return false;

        if (down) {
            if (e.getRepeatCount() == 0) {
                pressedUsages.add(usage);
                link.hidKey(PanelLink.PAGE_KEYBOARD, usage, true);
            }
        } else {
            pressedUsages.remove(usage);
            link.hidKey(PanelLink.PAGE_KEYBOARD, usage, false);
        }
        return true;
    }

    private static int mapToHid(int code, int scanCode) {
        if (code == KeyEvent.KEYCODE_SEARCH || code == KeyEvent.KEYCODE_ASSIST) {
            return MacKeyMap.HID_LGUI;
        }
        int u = MacKeyMap.androidKeyCodeToHid(code);
        if (u != 0) return u;
        return MacKeyMap.scanCodeToHid(scanCode);
    }

    void releaseAll() {
        if (link == null || pressedUsages.isEmpty()) {
            pressedUsages.clear();
            return;
        }
        for (int usage : pressedUsages) {
            link.hidKey(PanelLink.PAGE_KEYBOARD, usage, false);
        }
        pressedUsages.clear();
    }
}
