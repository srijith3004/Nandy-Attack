import scapy.all as scapy
import inspect
print('version', getattr(scapy, '__version__', 'unknown'))
print('sniff signature', inspect.signature(scapy.sniff))
print('has conf', hasattr(scapy, 'conf'))
print('conf l3', [a for a in dir(scapy.conf) if 'L3socket' in a or 'L3Socket' in a])
