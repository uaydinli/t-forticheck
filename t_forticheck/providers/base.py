"""Read-only firewall provider contract."""
from abc import ABC,abstractmethod
from typing import Any
from t_forticheck.models import Device,PolicyRule

class FirewallProvider(ABC):
    vendor:str
    @abstractmethod
    async def healthcheck(self,device:Device)->bool: ...
    @abstractmethod
    async def collect_config(self,device:Device)->dict[str,Any]: ...
    @abstractmethod
    def parse_policies(self,device:Device,config:dict[str,Any])->list[PolicyRule]: ...
    async def apply_change(self,*_:Any,**__:Any)->None:
        raise NotImplementedError("Device writes are disabled in this release.")
