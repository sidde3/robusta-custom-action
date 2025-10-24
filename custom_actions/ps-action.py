from robusta.api import *
import requests
import os
import re

REMEDIATE_AGENT_URL = os.getenv("REMEDIATE_AGENT_URL")

REMEDIATION_GUIDES = {
    "cpu-quota": "Increase CPU limits",
    "memory-quota": "Increase memory limits",
}

def remediate_action(guide: str) -> str:
    try:
        response = requests.post(
            f"{REMEDIATE_AGENT_URL}/query",
            json={"query": guide},
            timeout=600
        )
        response.raise_for_status()
        return response.json()
    except requests.exceptions.Timeout:
        return {"results": "Error: Request to REMEDIATE Agent timed out"}
    except requests.exceptions.ConnectionError:
        return {"results": f"Error: Could not connect to REMEDIATE Agent at {REMEDIATE_AGENT_URL}"}
    except Exception as e:
        return {"results": f"Error querying REMEDIATE Agent: {str(e)}"}

@action
def ps_action(event: PodEvent):
    namespace = event.metadata.namespace
    pod_name = pod.metadata.name
    pod = event.get_pod()
    msg = event.message
    remediation_guide = None

    if "must specify limits.cpu" in msg:
        remediation_guide = REMEDIATION_GUIDES["cpu-quota"] + " in " + namespace + " namespace"
    elif "must specify limits.memory" in msg:   
        remediation_guide = REMEDIATION_GUIDES["memory-quota"] + " in " + namespace + " namespace"
    else:
        remediation_guide = "No remediation guide found"
    
    callback_block = CallbackBlock(
    choices={
        "Run Remediation": CallbackChoice(
            action=remediate_action, 
            parameters={"remediation_guide": remediation_guide}  
        )
    })

    event.add_enrichment([callback_block])
