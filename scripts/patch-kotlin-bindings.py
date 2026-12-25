#!/usr/bin/env python3
"""Makes UniFFI's generated Kotlin bindings safe on Android 8.0 and 8.1 (API 26 and 27).

UniFFI calls `java.lang.ref.Reference.reachabilityFence`, which Android only has since API 28.
Older devices would fail with NoSuchMethodError on the first call to any object. The same
guarantee is given here by a write to a volatile field, which is how Android implements it.

Also marks the classes that use `java.lang.ref.Cleaner` (API 33) as checked: the bindings look
the class up before they use it.

Run by generate-bindings.sh and build-android.sh. Fails if the generated text is not as expected,
for example after a UniFFI update.

Usage: patch-kotlin-bindings.py <bitchat_core.kt>
"""

import pathlib
import sys

FENCE_CALL = "java.lang.ref.Reference.reachabilityFence(this)"
CLEANER_CLASSES = ("private class JavaLangRefCleaner ", "private class JavaLangRefCleanable(")
HELPER_ANCHOR = "/**\n * The cleaner interface for Object finalization code to run."
HELPER = """/**
 * Keeps an object reachable until this call, like `java.lang.ref.Reference.reachabilityFence`,
 * which Android lacks before API 28.
 */
private object UniffiReachability {
    @Volatile
    private var sink: Any? = null

    fun fence(value: Any) {
        sink = value
        sink = null
    }
}

"""


def patch(text: str) -> str:
    if HELPER in text:
        raise ValueError("already patched")
    if FENCE_CALL not in text:
        raise ValueError("no reachabilityFence call: check whether this patch is still needed")
    for anchor in (HELPER_ANCHOR, *CLEANER_CLASSES):
        if text.count(anchor) != 1:
            raise ValueError(f"expected exactly one {anchor!r}")
    text = text.replace(FENCE_CALL, "UniffiReachability.fence(this)")
    if "Reference.reachabilityFence(" in text:
        raise ValueError("unknown form of reachabilityFence call")
    text = text.replace(HELPER_ANCHOR, HELPER + HELPER_ANCHOR)
    for cls in CLEANER_CLASSES:
        text = text.replace(cls, '@Suppress("NewApi")\n' + cls)
    return text


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    path = pathlib.Path(sys.argv[1])
    try:
        path.write_text(patch(path.read_text(encoding="utf-8")), encoding="utf-8")
    except ValueError as error:
        print(f"ERROR: cannot patch {path.name}: {error}", file=sys.stderr)
        return 1
    print(f"OK: patched {path.name} for Android API 26+")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
