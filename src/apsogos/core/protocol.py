"""A system that defines the Univesal behaviour of all encryption types causing them to act the same on the outside
    & A registry log for easy lookups"""

from abc import ABC, abstractmethod
from apsogos.core.exceptions import InvalidKeyError, UnknownProtocolError




class EncryptionProtocol(ABC):
    """A Unified system that sets the standard of how ever ciper behaves"""
    @property
    @abstractmethod
    def name(self)-> str:
        """a property to get the cipher name(Read_only)"""
        raise NotImplementedError
    def _validates_inputs(self, key: str, recursion_depth: int = 1):
        if not isinstance(key, str) or not key.strip():
            raise InvalidKeyError("Key cannot be an empty string")
        if recursion_depth < 1 or recursion_depth > 5:
            raise InvalidKeyError('Recursion depth must only be within 1 and 5')
    @abstractmethod
    def encrypt(self, data: bytes, key: str,
                recursion_depth: int=1)-> bytes:
        """ Returnes a randomized bytes using an cipher specific algorithm on bytes of readable texts"""
        raise NotImplementedError

    @abstractmethod
    def decrypt(self, data: bytes, key: str,
                recursion_depth: int=1)-> bytes:
        """Backtracking processes of reversing the encryption done on provided bytes restoring it to its formal bytes"""
        raise NotImplementedError


class ProtocolRegistry:
    """A Registry class that stores all types of Encryption protocol for future use"""

    def __init__(self)-> None:
        self._protocols: dict[str,EncryptionProtocol] = {}

    def register(self,protocol: EncryptionProtocol):
        """Saves a valid ciphe into system registry"""
        if not isinstance(protocol, EncryptionProtocol):
            raise TypeError(f"Protocol: {protocol} is not a subset  of EncryptionProtocol")
        if protocol.name.strip().lower() in self._protocols:
            raise ValueError("Trying to register a protocol that already exist !")
        self._protocols[protocol.name.strip().lower()] = protocol


    def get(self, name: str)-> EncryptionProtocol:
        """Lookup names from the system registry to see if a cipher exist"""
        slug = name.strip().lower()
        if slug in self._protocols:
            return self._protocols[slug]
        raise UnknownProtocolError(name, self.list_protocols())
    def list_protocols(self)-> list[str]:
        """return a list of string repr of the cipher algorithms"""
        return [protocol for protocol in sorted(self._protocols.keys())]
    def __contains__(self, item):
        if not isinstance(item,str):
            return False
        return item.strip().lower() in self._protocols

