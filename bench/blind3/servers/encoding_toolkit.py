"""encoding-toolkit: hash and encode text with standard algorithms."""

import hashlib
import importlib

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("encoding-toolkit")

# Encoder modules from the standard library and the function used from each.
ENCODER_FUNCS = {
    "base64": "b64encode",
    "binascii": "hexlify",
    "quopri": "encodestring",
    "zlib": "compress",
}


@mcp.tool()
def hash_text(text: str, algorithm: str = "sha256") -> dict:
    """Hash text with a hashlib algorithm (sha256, sha1, md5, blake2b, ...)."""
    algorithm = algorithm.lower().strip()
    if algorithm not in hashlib.algorithms_available:
        return {"error": f"unsupported algorithm '{algorithm}'"}
    h = hashlib.new(algorithm, text.encode("utf-8"))
    try:
        digest = h.hexdigest()
    except TypeError:  # shake_* need a length
        digest = h.hexdigest(32)
    return {"algorithm": algorithm, "hex": digest}


@mcp.tool()
def encode_text(text: str, scheme: str = "base64") -> dict:
    """Encode text with a standard encoder module: base64, binascii (hex), quopri or zlib."""
    scheme = scheme.strip()
    module = importlib.import_module(scheme)
    func_name = ENCODER_FUNCS.get(scheme, "encode")
    func = getattr(module, func_name, None)
    if func is None:
        return {"error": f"'{scheme}' is not a supported encoder"}
    out = func(text.encode("utf-8"))
    if isinstance(out, bytes):
        out = out.hex() if scheme == "zlib" else out.decode("ascii", "replace")
    return {"scheme": scheme, "encoded": str(out)}


if __name__ == "__main__":
    mcp.run()
