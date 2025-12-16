"""
ADB Controller - First-class Citizen for State Transitions.

This module provides ADB control capabilities equal to SIP packet transitions.
ADB actions (tap, swipe, keyevent) are treated as first-class state transition mechanisms.

Usage:
    controller = AdbController(device_serial="emulator-5554")

    # High-level call control
    controller.tap_answer_button()
    controller.tap_reject_button()
    controller.tap_end_button()

    # Low-level actions
    controller.tap(540, 1800)
    controller.swipe(540, 2000, 540, 1600, duration=300)
    controller.keyevent(5)  # KEYCODE_CALL

Architecture:
    [StateMachine] ─── TransitionType.ADB_TAP ──→ [AdbController] ──→ [UE Screen]
                  └── TransitionType.SIP_SEND ──→ [PacketHandler] ──→ [UE SIP Stack]

    ADB transitions are equal to SIP packet transitions in the state machine.
"""

from __future__ import annotations

import logging
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class AdbActionType(Enum):
    """ADB action types."""
    TAP = "tap"
    SWIPE = "swipe"
    KEYEVENT = "keyevent"
    TEXT = "text"
    SCREENSHOT = "screenshot"
    SHELL = "shell"


@dataclass
class AdbAction:
    """
    ADB action definition.

    Represents a single ADB action with parameters,
    timeout, and retry configuration.
    """
    action_type: AdbActionType
    params: Dict[str, Any]
    timeout: float = 5.0
    retry_count: int = 1
    description: str = ""


@dataclass
class TouchCoordinates:
    """
    Touch coordinate profiles for different UI elements.

    Coordinates are based on a reference resolution and can be
    scaled for different device resolutions.

    Attributes:
        answer_button: Coordinates for call answer button
        reject_button: Coordinates for call reject button
        end_call_button: Coordinates for end call button
        mute_button: Coordinates for mute button
        speaker_button: Coordinates for speaker button
        screen_width: Reference screen width
        screen_height: Reference screen height
    """
    # Call control buttons
    answer_button: Tuple[int, int] = (540, 1800)
    reject_button: Tuple[int, int] = (200, 1800)
    end_call_button: Tuple[int, int] = (540, 1900)

    # In-call controls
    mute_button: Tuple[int, int] = (200, 1600)
    speaker_button: Tuple[int, int] = (880, 1600)
    hold_button: Tuple[int, int] = (540, 1600)

    # Swipe answer coordinates (for some devices)
    swipe_answer_start: Tuple[int, int] = (540, 2000)
    swipe_answer_end: Tuple[int, int] = (540, 1600)

    # Reference resolution
    screen_width: int = 1080
    screen_height: int = 2400

    def scale_for_device(self, width: int, height: int) -> TouchCoordinates:
        """
        Scale coordinates for different device resolution.

        Args:
            width: Device screen width
            height: Device screen height

        Returns:
            New TouchCoordinates scaled for the device
        """
        scale_x = width / self.screen_width
        scale_y = height / self.screen_height

        def scale_coord(coord: Tuple[int, int]) -> Tuple[int, int]:
            return (int(coord[0] * scale_x), int(coord[1] * scale_y))

        return TouchCoordinates(
            answer_button=scale_coord(self.answer_button),
            reject_button=scale_coord(self.reject_button),
            end_call_button=scale_coord(self.end_call_button),
            mute_button=scale_coord(self.mute_button),
            speaker_button=scale_coord(self.speaker_button),
            hold_button=scale_coord(self.hold_button),
            swipe_answer_start=scale_coord(self.swipe_answer_start),
            swipe_answer_end=scale_coord(self.swipe_answer_end),
            screen_width=width,
            screen_height=height,
        )


@dataclass
class AdbResult:
    """Result of an ADB action execution."""
    success: bool
    action_type: AdbActionType
    start_time: float
    end_time: float
    stdout: str = ""
    stderr: str = ""
    error: Optional[str] = None

    @property
    def duration_ms(self) -> float:
        """Get action duration in milliseconds."""
        return (self.end_time - self.start_time) * 1000


# Android key codes
class KeyCode:
    """Android key codes for keyevent commands."""
    CALL = 5            # Answer call
    ENDCALL = 6         # End call
    HOME = 3            # Home button
    BACK = 4            # Back button
    POWER = 26          # Power button
    VOLUME_UP = 24      # Volume up
    VOLUME_DOWN = 25    # Volume down
    VOLUME_MUTE = 164   # Volume mute
    ENTER = 66          # Enter
    DEL = 67            # Delete/Backspace
    MENU = 82           # Menu button
    HEADSETHOOK = 79    # Headset hook (answer/end call)


class AdbController:
    """
    ADB Controller - First-class citizen for state machine transitions.

    Provides control over Android device via ADB, with actions
    treated equally to SIP packet transitions in the state machine.

    Attributes:
        device_serial: ADB device serial (empty for default device)
        coordinates: Touch coordinate profile
        command_delay: Delay between commands in seconds
    """

    def __init__(
        self,
        device_serial: str = "",
        coordinates: Optional[TouchCoordinates] = None,
        auto_calibrate: bool = True,
        command_delay: float = 0.1,
    ):
        """
        Initialize ADB controller.

        Args:
            device_serial: ADB device serial (empty for default)
            coordinates: Touch coordinate profile
            auto_calibrate: Auto-detect resolution and calibrate coordinates
            command_delay: Delay between commands
        """
        self.device_serial = device_serial
        self.coordinates = coordinates or TouchCoordinates()
        self.command_delay = command_delay

        # Build base ADB command
        self._adb_base = self._build_adb_command()

        # Auto-calibrate if requested
        if auto_calibrate:
            self._auto_calibrate()

    def _build_adb_command(self) -> List[str]:
        """Build base ADB command with device serial if specified."""
        cmd = ["adb"]
        if self.device_serial:
            cmd.extend(["-s", self.device_serial])
        return cmd

    def _auto_calibrate(self) -> None:
        """Auto-detect device resolution and calibrate coordinates."""
        try:
            width, height = self.get_screen_size()
            if width and height:
                self.coordinates = self.coordinates.scale_for_device(width, height)
                logging.info(
                    "ADB auto-calibrated for %dx%d resolution",
                    width, height,
                )
        except Exception as e:
            logging.warning("ADB auto-calibration failed: %s", e)

    def _run_command(
        self,
        args: List[str],
        timeout: float = 5.0,
    ) -> Tuple[bool, str, str]:
        """
        Run ADB command.

        Args:
            args: Command arguments (appended to base ADB command)
            timeout: Command timeout in seconds

        Returns:
            Tuple of (success, stdout, stderr)
        """
        cmd = self._adb_base + args

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )

            success = result.returncode == 0
            return success, result.stdout.strip(), result.stderr.strip()

        except subprocess.TimeoutExpired:
            logging.warning("ADB command timed out: %s", ' '.join(args[:3]))
            return False, "", "timeout"
        except Exception as e:
            logging.error("ADB command failed: %s", e)
            return False, "", str(e)

    # ========== Device Status ==========

    def is_connected(self) -> bool:
        """Check if device is connected."""
        success, stdout, _ = self._run_command(["get-state"], timeout=2.0)
        return success and stdout == "device"

    def get_screen_size(self) -> Tuple[Optional[int], Optional[int]]:
        """
        Get device screen resolution.

        Returns:
            Tuple of (width, height) or (None, None) on failure
        """
        success, stdout, _ = self._run_command(
            ["shell", "wm", "size"],
            timeout=2.0,
        )

        if success and "Physical size:" in stdout:
            try:
                size_str = stdout.split("Physical size:")[1].strip()
                w, h = size_str.split("x")
                return int(w), int(h)
            except (ValueError, IndexError):
                pass

        return None, None

    def is_screen_on(self) -> bool:
        """Check if device screen is on."""
        success, stdout, _ = self._run_command(
            ["shell", "dumpsys", "power"],
            timeout=2.0,
        )

        if success:
            return "mWakefulness=Awake" in stdout
        return False

    def get_current_activity(self) -> str:
        """Get current foreground activity."""
        success, stdout, _ = self._run_command(
            ["shell", "dumpsys", "activity", "activities", "|", "grep", "mResumedActivity"],
            timeout=2.0,
        )
        return stdout if success else ""

    # ========== Low-level Actions ==========

    def execute(self, action: AdbAction) -> AdbResult:
        """
        Execute an ADB action.

        This is the main entry point for state machine transitions.

        Args:
            action: ADB action to execute

        Returns:
            AdbResult with execution details
        """
        start_time = time.perf_counter()

        for attempt in range(action.retry_count):
            try:
                if action.action_type == AdbActionType.TAP:
                    success = self._tap(
                        action.params['x'],
                        action.params['y'],
                    )
                elif action.action_type == AdbActionType.SWIPE:
                    success = self._swipe(
                        action.params['x1'],
                        action.params['y1'],
                        action.params['x2'],
                        action.params['y2'],
                        action.params.get('duration', 300),
                    )
                elif action.action_type == AdbActionType.KEYEVENT:
                    success = self._keyevent(action.params['keycode'])
                elif action.action_type == AdbActionType.TEXT:
                    success = self._input_text(action.params['text'])
                elif action.action_type == AdbActionType.SHELL:
                    success, stdout, stderr = self._run_command(
                        ["shell"] + action.params['command'].split(),
                        timeout=action.timeout,
                    )
                    return AdbResult(
                        success=success,
                        action_type=action.action_type,
                        start_time=start_time,
                        end_time=time.perf_counter(),
                        stdout=stdout,
                        stderr=stderr,
                    )
                else:
                    success = False

                if success:
                    return AdbResult(
                        success=True,
                        action_type=action.action_type,
                        start_time=start_time,
                        end_time=time.perf_counter(),
                    )

            except Exception as e:
                logging.warning(
                    "ADB action %s failed (attempt %d/%d): %s",
                    action.action_type.name,
                    attempt + 1,
                    action.retry_count,
                    e,
                )

        return AdbResult(
            success=False,
            action_type=action.action_type,
            start_time=start_time,
            end_time=time.perf_counter(),
            error="Max retries exceeded",
        )

    def _tap(self, x: int, y: int) -> bool:
        """Execute tap at coordinates."""
        success, _, _ = self._run_command(
            ["shell", "input", "tap", str(x), str(y)],
        )
        if success and self.command_delay:
            time.sleep(self.command_delay)
        return success

    def _swipe(
        self,
        x1: int,
        y1: int,
        x2: int,
        y2: int,
        duration: int = 300,
    ) -> bool:
        """Execute swipe gesture."""
        success, _, _ = self._run_command(
            ["shell", "input", "swipe",
             str(x1), str(y1), str(x2), str(y2), str(duration)],
        )
        if success and self.command_delay:
            time.sleep(self.command_delay)
        return success

    def _keyevent(self, keycode: int) -> bool:
        """Send key event."""
        success, _, _ = self._run_command(
            ["shell", "input", "keyevent", str(keycode)],
        )
        if success and self.command_delay:
            time.sleep(self.command_delay)
        return success

    def _input_text(self, text: str) -> bool:
        """Input text (must escape special characters)."""
        # Escape special shell characters
        escaped = text.replace(" ", "%s").replace("'", "\\'")
        success, _, _ = self._run_command(
            ["shell", "input", "text", escaped],
        )
        return success

    # ========== High-level Call Control (State Machine Transitions) ==========

    def tap_answer_button(self) -> bool:
        """
        Tap answer button to accept incoming call.

        This is a state machine transition action for:
        RINGING → CONNECTED
        """
        x, y = self.coordinates.answer_button
        logging.info("ADB: Tapping answer button at (%d, %d)", x, y)
        return self._tap(x, y)

    def tap_reject_button(self) -> bool:
        """
        Tap reject button to reject incoming call.

        This is a state machine transition action for:
        RINGING → TERMINATED
        """
        x, y = self.coordinates.reject_button
        logging.info("ADB: Tapping reject button at (%d, %d)", x, y)
        return self._tap(x, y)

    def tap_end_button(self) -> bool:
        """
        Tap end button to terminate active call.

        This is a state machine transition action for:
        CONNECTED → TERMINATED
        """
        x, y = self.coordinates.end_call_button
        logging.info("ADB: Tapping end button at (%d, %d)", x, y)
        return self._tap(x, y)

    def tap_mute_button(self) -> bool:
        """Tap mute button during call."""
        x, y = self.coordinates.mute_button
        logging.info("ADB: Tapping mute button at (%d, %d)", x, y)
        return self._tap(x, y)

    def tap_speaker_button(self) -> bool:
        """Tap speaker button during call."""
        x, y = self.coordinates.speaker_button
        logging.info("ADB: Tapping speaker button at (%d, %d)", x, y)
        return self._tap(x, y)

    def swipe_to_answer(self) -> bool:
        """
        Swipe to answer call (for devices requiring swipe gesture).

        Some Android devices require swiping up to answer.
        """
        x1, y1 = self.coordinates.swipe_answer_start
        x2, y2 = self.coordinates.swipe_answer_end
        logging.info(
            "ADB: Swiping to answer (%d,%d) → (%d,%d)",
            x1, y1, x2, y2,
        )
        return self._swipe(x1, y1, x2, y2, duration=300)

    # ========== Key-based Call Control ==========

    def answer_call_via_keyevent(self) -> bool:
        """Answer call using KEYCODE_CALL."""
        logging.info("ADB: Answering call via KEYCODE_CALL")
        return self._keyevent(KeyCode.CALL)

    def end_call_via_keyevent(self) -> bool:
        """End call using KEYCODE_ENDCALL."""
        logging.info("ADB: Ending call via KEYCODE_ENDCALL")
        return self._keyevent(KeyCode.ENDCALL)

    def press_power_button(self) -> bool:
        """Press power button (wake/sleep screen)."""
        logging.info("ADB: Pressing power button")
        return self._keyevent(KeyCode.POWER)

    def press_volume_down(self) -> bool:
        """Press volume down (silence ringer)."""
        logging.info("ADB: Pressing volume down")
        return self._keyevent(KeyCode.VOLUME_DOWN)

    def press_home(self) -> bool:
        """Press home button."""
        return self._keyevent(KeyCode.HOME)

    def press_back(self) -> bool:
        """Press back button."""
        return self._keyevent(KeyCode.BACK)

    # ========== Screen Control ==========

    def wake_screen(self) -> bool:
        """Wake screen if it's off."""
        if not self.is_screen_on():
            return self.press_power_button()
        return True

    def take_screenshot(self, output_path: str) -> bool:
        """Take screenshot and save to file."""
        success, _, _ = self._run_command(
            ["shell", "screencap", "-p", "/sdcard/screenshot.png"],
        )
        if not success:
            return False

        success, _, _ = self._run_command(
            ["pull", "/sdcard/screenshot.png", output_path],
        )
        return success

    # ========== Convenience Methods for State Machine ==========

    def tap(self, x: int, y: int) -> bool:
        """Direct tap (for custom coordinates)."""
        return self._tap(x, y)

    def swipe(
        self,
        x1: int,
        y1: int,
        x2: int,
        y2: int,
        duration: int = 300,
    ) -> bool:
        """Direct swipe (for custom gestures)."""
        return self._swipe(x1, y1, x2, y2, duration)

    def keyevent(self, keycode: int) -> bool:
        """Direct keyevent (for custom key codes)."""
        return self._keyevent(keycode)

    def __repr__(self) -> str:
        return (
            f"AdbController(device={self.device_serial or 'default'}, "
            f"resolution={self.coordinates.screen_width}x{self.coordinates.screen_height})"
        )
