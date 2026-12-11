import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
import { assessText, ENGINE_VERSION } from "./engine.js";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json"};
Deno.serve(async(req)=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
 if(req.method!=="POST")return new Response(JSON.stringify({error:"Method not allowed"}),{status:405,headers:cors});
 try{
  const token=(req.headers.get("Authorization")??"").replace(/^Bearer\s+/i,"");
  if(!token)return new Response(JSON.stringify({error:"Authentication required"}),{status:401,headers:cors});
  const url=Deno.env.get("SUPABASE_URL"),key=Deno.env.get("SUPABASE_ANON_KEY")??Deno.env.get("SUPABASE_PUBLISHABLE_KEY");
  if(!url||!key)throw new Error("Supabase environment is not configured");
  const client=createClient(url,key,{global:{headers:{Authorization:"Bearer "+token}},auth:{persistSession:false,autoRefreshToken:false}});
  const {data:authData,error:authError}=await client.auth.getUser(token);
  if(authError||!authData.user)return new Response(JSON.stringify({error:"Invalid or expired session"}),{status:401,headers:cors});
  const body=await req.json(),text=typeof body.text==="string"?body.text:"",workspaceId=typeof body.workspace_id==="string"?body.workspace_id:"",assetId=typeof body.asset_id==="string"&&body.asset_id?body.asset_id:null;
  if(text.trim().length<12)return new Response(JSON.stringify({error:"Text must contain at least 12 characters"}),{status:400,headers:cors});
  if(text.length>20000)return new Response(JSON.stringify({error:"Maximum input length is 20,000 characters"}),{status:413,headers:cors});
  if(!workspaceId)return new Response(JSON.stringify({error:"Workspace is required"}),{status:400,headers:cors});
  const {data:workspace,error:workspaceError}=await client.from("workspaces").select("id").eq("id",workspaceId).single();
  if(workspaceError||!workspace)return new Response(JSON.stringify({error:"Workspace not found or access denied"}),{status:404,headers:cors});
  if(assetId){const {data:asset,error:assetError}=await client.from("ai_assets").select("id").eq("id",assetId).eq("workspace_id",workspaceId).single();if(assetError||!asset)return new Response(JSON.stringify({error:"AI asset not found in this workspace"}),{status:400,headers:cors});}
  const {data:policies,error:policyError}=await client.from("guardrail_policies").select("id,name,rules").eq("workspace_id",workspaceId).eq("enabled",true);
  if(policyError)throw policyError;
  const assessment=assessText(text,policies??[]);
  const findings=assessment.findings.map(f=>({...f,description:f.title+" was detected by a deterministic security rule. Review the surrounding context before taking action.",owner_user_id:authData.user.id}));
  const now=new Date().toISOString();
  const {data:scan,error:scanError}=await client.from("scans").insert({owner_user_id:authData.user.id,workspace_id:workspaceId,asset_id:assetId,scan_type:"baseline",status:"completed",risk_score:assessment.score,summary:{engine:ENGINE_VERSION,checks_run:assessment.checksRun,findings_count:findings.length,retained_input:false,decision:assessment.decision,applied_policy_count:assessment.appliedPolicies.length,disclaimer:"Pattern-based assessment and policy decision only; not a live model penetration test or security certification."},started_at:now,completed_at:now}).select("id").single();
  if(scanError||!scan)throw scanError??new Error("Could not save assessment");
  if(findings.length){const {error:findingsError}=await client.from("findings").insert(findings.map(f=>({...f,scan_id:scan.id})));if(findingsError){await client.from("scans").delete().eq("id",scan.id);throw findingsError;}}
  await client.from("audit_events").insert({owner_user_id:authData.user.id,workspace_id:workspaceId,action:"scan.completed",resource_type:"scan",resource_id:scan.id,metadata:{risk_score:assessment.score,findings_count:findings.length,engine:ENGINE_VERSION,decision:assessment.decision,applied_policy_count:assessment.appliedPolicies.length}});
  return new Response(JSON.stringify({scan_id:scan.id,risk_score:assessment.score,findings_count:findings.length,engine:ENGINE_VERSION,decision:assessment.decision,applied_policies:assessment.appliedPolicies,retained_input:false}),{status:200,headers:cors});
 }catch(error){console.error("nexora-scan error",error);return new Response(JSON.stringify({error:error?.message??"Internal scanner error"}),{status:500,headers:cors});}
});