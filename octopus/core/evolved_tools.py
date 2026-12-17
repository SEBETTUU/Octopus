import socket
import requests

def real_evolved_tool(task, context):
    """Hace un ping TCP al dominio para comprobar si el puerto está abierto."""
    # En Octopus, task.target tiene el dominio
    raw_target = task.target.replace("https://", "").replace("http://", "").split("/")[0]
    domain = raw_target
    target_port = None
    if ":" in raw_target and raw_target.count(":") == 1:
        host_part, port_part = raw_target.split(":", 1)
        if port_part.isdigit():
            domain = host_part
            target_port = int(port_part)

    payload = getattr(task, "payload", None) or {}
    port = payload.get("port") or target_port or 80
    timeout = payload.get("timeout", 5)
    
    result = {
        "status": "success",
        "target": domain,
        "action": "TCP Ping"
    }
    
    try:
        addr_info = socket.getaddrinfo(domain, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        connected = False
        
        for family, socktype, proto, canonname, sockaddr in addr_info:
            try:
                s = socket.socket(family, socktype, proto)
                s.settimeout(timeout)
                s.connect(sockaddr)
                s.close()
                connected = True
                break
            except Exception:
                continue
        
        if connected:
            result["message"] = f"Host {domain}:{port} está accesible (Ping OK)."
        else:
            result["status"] = "failed"
            result["message"] = f"No se pudo conectar a {domain}:{port}."
            
    except Exception as e:
        result["status"] = "failed"
        result["message"] = f"Error resolviendo o conectando: {str(e)}"
        
    return result
