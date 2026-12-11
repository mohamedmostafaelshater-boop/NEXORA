import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
import { evaluateGateway } from "./engine.js";
const cors = {"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json"};
const reply=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers:cors});
Deno.serve(async(req)=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
 if(req.method!=="POST")return reply({error:"Method not allowed"},405);
 try{
  const token=(req.headers.get("Authorization")??"").replace(/^Bearer\s+/i,"");
  if(!token)return reply({error:"Authentication required"},401);
  const url=Deno.env.get("SUPABASE_URL"),key=Deno.env.get("SUPABASE_ANON_KEY")??Deno.env.get("SUPABASE_PUBLISHABLE_KEY");
  if(!url||!key)throw new Error("Supabase environment is not configured");
  const client=createClient(url,key,{global:{headers:{Authorization:"Bearer "+token}},auth:{persistSession:false,autoRefreshToken:false}});
  const {data:authData,error:authError}=await client.auth.getUser(token);
  if(authError||!authData.user)return reply({error:"Invalid or expired session"},401);
  const body=await req.json(),input=typeof body.text==="string"?body.text:"",workspaceId=typeof body.workspace_id==="string"?body.workspace_id:"";
  if(input.trim().length<12)return reply({error:"Text must contain at least 12 characters"},400);
  if(input.length>20000)return reply({error:"Maximum input length is 20,000 characters"},413);
  if(!workspaceId)return reply({error:"Workspace is required"},400);
  const {data:workspace,error:workspaceError}=await client.from("workspaces").select("id").eq("id",workspaceId).single();
  if(workspaceError||!workspace)return reply({error:"Workspace not found or access denied"},404);
  const {data:policies,error:policyError}=await client.from("guardrail_policies").select("id,name,rules").eq("workspace_id",workspaceId).eq("enabled",true);
  if(policyError)throw policyError;
  const decision=evaluateGateway(input,policies??[]),requestId=crypto.randomUUID();
  const {error:auditError}=await client.from("audit_events").insert({owner_user_id:authData.user.id,workspace_id:workspaceId,action:decision.allowed?"gateway.allowed":"gateway.blocked",resource_type:"gateway_request",resource_id:requestId,metadata:{decision:decision.decision,risk_score:decision.risk_score,findings_count:decision.findings_count,applied_policy_count:decision.applied_policies.length,engine:decision.engine,input_retained:false,input_forwarded_to_model:false}});
  if(auditError)throw auditError;
  return reply({request_id:requestId,...decision},decision.httpStatus);
 }catch(error){console.error("nexora-gateway error",error);return reply({error:error?.message??"Gateway error"},500);}
});