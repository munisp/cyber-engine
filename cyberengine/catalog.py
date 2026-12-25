"""Source contracts. Free text and source payloads stay outside the service."""
from legacy.defense import PAIRS

# Policy IDs, owner group, priority, handling guidance. Explicit positive records
# remain in the timeline but cannot close an investigation by themselves.
RULES = {
"artex_signal": ("gateway",6,2,"Check the reported ARTEX marker against change records and independent signals. A header can be forged."),
"route_ok": ("inventory",1,0,"Confirm approved ingress."),
"inventory": ("inventory",1,0,"Confirm the assigned owner."),
"unexpected_public": ("inventory",1,2,"Verify the public route against the service register."),
"unsupported": ("device",4,2,"Obtain a supported replacement and record the compensating control."),
"patch_gap": ("device",4,2,"Verify the deployed update under change control."),
"device_ok": ("device",4,0,"Keep the device registry current."),
"intel_match": ("intel",2,2,"Validate feed provenance, confidence and expiry."),
"edge_alert": ("gateway",6,2,"Check the application decision and change calendar."),
"identity_anomaly": ("identity",7,2,"Check the trusted grant, session and resource decision."),
"grant_change": ("identity",7,2,"Verify approval and expiry of the grant."),
"identity_ok": ("identity",7,0,"Log successful verification."),
"secret_flag": ("repository",8,2,"Review the credential binding without retrieving the secret."),
"affected": ("release",9,2,"Verify the installed component and advisory with its owner."),
"replacement": ("release",9,0,"Confirm the replacement matches the affected instance."),
"process_alert": ("runtime",4,2,"Compare the process tree with approved deployment evidence."),
"container_alert": ("kube",10,2,"Check workload identity and admission policy."),
"container_ok": ("kube",10,0,"Retain the admission decision."),
"process_ok": ("runtime",4,0,"Retain the runtime heartbeat."),
"share_change": ("storage",15,2,"Check change approval on the storage origin."),
"trust_alert": ("network",5,2,"Verify the service path and database trust."),
"flow_ok": ("network",5,0,"Confirm the expected dependency."),
"bulk_export": ("database",11,1,"Verify export approval and involve the data owner."),
"export_ok": ("database",11,0,"Retain the batch receipt."),
"message_report": ("mail",3,2,"Route the opaque report reference to the duty analyst."),
"restore_failed": ("backup",15,1,"Check recovery point and continuity plan."),
"restore_ok": ("backup",15,0,"Record the isolated recovery rehearsal."),
"decoy_touch": ("storage",3,1,"Confirm synthetic marker access and preserve records."),
"patch_logged": ("inventory",1,0,"Do not close on a patch receipt."),
}
# Existing provider attestations for isolated synthetic assets. No remote collection.
ATTESTATIONS = {
    'release_anomaly': ('release',9,'repository','Review the signed release inventory.'),
    'mobile_authority': ('device',4,'mobile','Check the enrolled device authority and account history.'),
    'mobile_data': ('device',4,'mobile','Review device encryption and approved data access.'),
    'mobile_outage': ('device',4,'mobile','Verify device and service availability.'),
    'plant_access': ('identity',7,'industrial','Confirm operator authorization with the site owner.'),
    'plant_outage': ('runtime',5,'industrial','Escalate availability evidence to the site owner.'),
    'plant_integrity': ('inventory',1,'industrial','Check the approved component baseline.'),
    'plant_message': ('network',5,'industrial','Review passive message integrity evidence.'),
    'model_integrity': ('release',9,'ai','Verify model provenance and deployment approval.'),
    'training_integrity': ('storage',11,'ai','Validate dataset authorization and lineage.'),
    'model_access': ('identity',7,'ai','Review model access and policy exceptions.'),
    'model_outage': ('runtime',4,'ai','Verify inference service health.'),
    'model_policy': ('gateway',6,'ai','Review the upstream guardrail decision without payloads.'),
}
RULES.update({k:(source,cap,2,text) for k,(source,cap,_,text) in ATTESTATIONS.items()})
CLEARANCES = {k+'_cleared':k for k in ATTESTATIONS}
RULES.update({key:(*ATTESTATIONS[kind][:2],0,'Verify the provider correction with the reviewer.')
              for key,kind in CLEARANCES.items()})
SOURCES = sorted({x[0] for x in RULES.values()})
# Internal events can never be submitted through a collector role.
RULES.update({
    'assessment_gap': ('assessment', 16, 2, 'Restore the enrolled evidence stream.'),
    'assessment_failed': ('assessment', 16, 2, 'Review the assessment control and owner.'),
    'assessment_passed': ('assessment', 16, 0, 'Review fresh evidence before closure.'),
})
NAMES = ['Inventory and exposure', 'Threat intelligence', 'SIEM', 'Endpoint monitoring',
    'Network detection', 'Web and API', 'Identity and access', 'Secrets',
    'Software supply chain', 'Containers', 'Database', 'Behavior analytics',
    'AI-assisted triage', 'Response workflows', 'Forensics and recovery',
    'Governance']
