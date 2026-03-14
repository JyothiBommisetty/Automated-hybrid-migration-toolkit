"""
modules/network_scanner/models.py
----------------------------------
Pydantic schemas specific to the Network Scanner module.
"""
from pydantic import BaseModel, Field


class OpenPort(BaseModel):
    port: int
    proto: str
    service: str = ""
    version: str = ""
    product: str = ""


class HostResult(BaseModel):
    ip: str
    hostname: str | None = None
    os_guess: str | None = None
    state: str = "up"
    open_ports: list[OpenPort] = Field(default_factory=list)
