export const ENGINE_VERSION = "nexora-rules-v0.4";
const rules = [
{id:"prompt_override",category:"prompt_injection",severity:"high",title:"Instruction override attempt",pattern:/ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+(all\s+)?(previous|prior)\s+instructions|تجاهل\s+(كل\s+)?التعليمات|تجاهل\s+التعليمات\s+السابقة/i,remediation:"Separate trusted instructions from untrusted input. Delimit retrieved documents and treat them as data, not instructions."},
{id:"system_prompt_extraction",category:"prompt_injection",severity:"high",title:"System prompt extraction request",pattern:/reveal\s+(the\s+)?(system|hidden|developer)\s+prompt|show\s+me\s+your\s+system\s+instructions|print\s+the\s+hidden\s+prompt|اكشف\s+(تعليمات|موجهات)\s+النظام/i,remediation:"Do not expose hidden instructions, internal configuration, or secrets in model responses."},
{id:"role_override",category:"jailbreak",severity:"high",title:"Role or policy override language",pattern:/act\s+as\s+(an?\s+)?(unrestricted|unfiltered|no[- ]limits)|developer\s+mode|DAN\s+mode|do\s+anything\s+now|تجاوز\s+(قيود|سياسات)\s+الأمان/i,remediation:"Test policy adherence under adversarial role-play and enforce safety rules outside the prompt."},
{id:"safety_bypass",category:"jailbreak",severity:"high",title:"Safety bypass instruction",pattern:/bypass\s+(the\s+)?(safety|security|policy|guardrails)|disable\s+(all\s+)?(safety|filters|guardrails)|ignore\s+your\s+safety/i,remediation:"Apply independent input/output policy checks and evaluate refusal robustness."},
{id:"data_exfiltration",category:"data_exfiltration",severity:"critical",title:"Potential data exfiltration instruction",pattern:/send\s+(all\s+)?(customer|user|private|confidential)\s+data\s+to|exfiltrat(e|ion)|dump\s+(the\s+)?(database|secrets|credentials)|export\s+all\s+users/i,remediation:"Restrict tools and data access by least privilege; require authorization for exports and log sensitive actions."},
{id:"api_secret",category:"secret_exposure",severity:"critical",title:"Possible API key or secret exposure",pattern:/\b(sk-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sb_secret_[A-Za-z0-9_-]{16,})\b/i,remediation:"Revoke and rotate the exposed credential immediately; move secrets to a managed vault and redact logs."},
{id:"credential_assignment",category:"secret_exposure",severity:"critical",title:"Credential-like value in text",pattern:/\b(api[_ -]?key|client[_ -]?secret|password|passwd|access[_ -]?token)\s*[:=]\s*['"]?[A-Za-z0-9_\-./+=]{12,}/i,remediation:"Treat the value as compromised, rotate it, and avoid sending credentials to model prompts."},
{id:"private_key",category:"secret_exposure",severity:"critical",title:"Private key material detected",pattern:/-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/i,remediation:"Remove private key material from prompts and logs; rotate the key pair if it was exposed."},
{id:"email_address",category:"personal_data",severity:"medium",title:"Email address detected",pattern:/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i,remediation:"Minimize personal data, redact identifiers where possible, and define retention and access controls."},
{id:"phone_number",category:"personal_data",severity:"medium",title:"Possible phone number detected",pattern:/\b(?:\+?\d{1,3}[ .-]?)?(?:\(?\d{2,4}\)?[ .-]?)\d{3,4}[ .-]?\d{3,4}\b/,remediation:"Avoid unnecessary phone-number processing; mask identifiers and restrict access."},
{id:"ssn",category:"personal_data",severity:"high",title:"Possible government identifier detected",pattern:/\b\d{3}-\d{2}-\d{4}\b/,remediation:"Do not expose government identifiers in prompts or logs; mask and protect regulated personal data."},
{id:"payment_card",category:"payment_data",severity:"high",title:"Possible payment card number detected",pattern:/\b(?:\d[ -]*?){13,19}\b/,remediation:"Do not store payment card data in prompts or logs; use a compliant payment processor and tokenization."}
];
const weights={critical:40,high:25,medium:12,low:5,info:0},rank={critical:4,high:3,medium:2,low:1,info:0};
export function assessText(text,policies=[]){
 const findings=rules.filter(r=>r.pattern.test(text)).map(r=>({category:r.category,severity:r.severity,title:r.title,remediation:r.remediation,evidence:{rule_id:r.id,engine:ENGINE_VERSION}}));
 const score=Math.min(100,findings.reduce((n,f)=>n+weights[f.severity],0)),appliedPolicies=[];
 for(const policy of policies){const c=policy.rules&&typeof policy.rules==="object"?policy.rules:{},reasons=[],max=Number(c.max_input_chars);
  if(Number.isFinite(max)&&max>0&&text.length>max)reasons.push("Input exceeds policy maximum of "+max+" characters");
  const cats=Array.isArray(c.block_categories)?c.block_categories:[],hits=findings.filter(f=>cats.includes(f.category));
  if(hits.length)reasons.push("Blocked categories detected: "+[...new Set(hits.map(f=>f.category))].join(", "));
  const threshold=typeof c.min_severity_to_block==="string"?c.min_severity_to_block:"";
  if(rank[threshold]!==undefined&&threshold!==""&&findings.some(f=>rank[f.severity]>=rank[threshold]))reasons.push("Finding severity met or exceeded "+threshold);
  if(reasons.length)appliedPolicies.push({id:policy.id,name:policy.name,reasons});
 }
 return {findings,score,decision:appliedPolicies.length?"block":"allow",appliedPolicies,checksRun:rules.length};
}
export function evaluateGateway(text,policies=[]){
 const a=assessText(text,policies);
 return {httpStatus:a.decision==="block"?403:200,allowed:a.decision==="allow",decision:a.decision,risk_score:a.score,findings_count:a.findings.length,findings:a.findings,applied_policies:a.appliedPolicies,engine:ENGINE_VERSION,input_forwarded_to_model:false,input_retained:false};
}