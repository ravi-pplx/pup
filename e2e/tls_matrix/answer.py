"""mitmproxy addon: answer every request locally and log which hosts got through TLS."""
import os
from mitmproxy import http

LOG = os.environ["MATRIX_HOST_LOG"]


def request(flow: http.HTTPFlow) -> None:
    with open(LOG, "a") as f:
        f.write(flow.request.pretty_host + "\n")
    flow.response = http.Response.make(
        401, b'{"errors":[{"message":"matrix stub"}]}', {"Content-Type": "application/json"}
    )
