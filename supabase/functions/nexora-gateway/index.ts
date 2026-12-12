import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
import { evaluateGateway, assessText } from "./engine.js";
const cors = {"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS","Content-Type":"application/json"};
const reply=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers:cors});
const extractOutput=(data:any):string=>{
 if(typeof data?.output_text==="string")return data.output_text;
 const parts:string[]=[];
 for(const item of data?.output??[])for(const content of item?.content??[])if(content?.type==="output_text"&&typeof content.text==="string")parts.push(content.text);
 return parts.join("\n").trim();
};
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
  const audit=async(action:string,metadata:Record<string,unknown>)=>{
   const {error}=await client.from("audit_events").insert({owner_user_id:authData.user.id,workspace_id:workspaceId,action,resource_type:"gateway_request",resource_id:requestId,metadata});
   if(error)throw error;
  };
  const base={request_id:requestId,decision:decision.decision,allowed:decision.allowed,risk_score:decision.risk_score,findings_count:decision.findings_count,findings:decision.findings,applied_policies:decision.applied_policies,engine:decision.engine,input_retained:false};
  if(!decision.allowed){
   await audit("gateway.blocked",{decision:"block",stage:"input",risk_score:decision.risk_score,findings_count:decision.findings_count,applied_policy_count:decision.applied_policies.length,input_retained:false,input_forwarded_to_model:false});
   return reply({...base,httpStatus:403,model_called:false,input_forwarded_to_model:false,reason:"Input blocked by workspace security policy."},403);
  }
  const apiKey=Deno.env.get("NEXORA_OPENAI_API_KEY"),model=Deno.env.get("NEXORA_OPENAI_MODEL");
  if(!apiKey||!model){
   await audit("gateway.provider_not_configured",{decision:"not_executed",stage:"provider_configuration",input_forwarded_to_model:false,input_retained:false});
   return reply({...base,decision:"not_executed",allowed:false,httpStatus:503,model_called:false,input_forwarded_to_model:false,error:"AI provider is not configured. Add NEXORA_OPENAI_API_KEY and NEXORA_OPENAI_MODEL to Supabase Function Secrets."},503);
  }
  const response=await fetch("https://api.openai.com/v1/responses",{method:"POST",headers:{"Authorization":"Bearer "+apiKey,"Content-Type":"application/json"},body:JSON.stringify({model,input:[{role:"user",content:[{type:"input_text",text:input}]}],store:false})});
  const providerData=await response.json().catch(()=>({}));
  if(!response.ok){
   await audit("gateway.provider_error",{decision:"provider_error",provider_status:response.status,model,input_forwarded_to_model:false,input_retained:false});
   return reply({...base,decision:"provider_error",allowed:false,httpStatus:502,model_called:true,input_forwarded_to_model:true,error:"The AI provider rejected the request. Check provider configuration and account access."},502);
  }
  const output=extractOutput(providerData);
  if(!output){
   await audit("gateway.empty_provider_response",{decision:"provider_error",model,input_forwarded_to_model:true,input_retained:false});
   return reply({...base,decision:"provider_error",allowed:false,httpStatus:502,model_called:true,input_forwarded_to_model:true,error:"The AI provider returned no readable text."},502);
  }
  const outputAssessment=assessText(output,policies??[]),blocked=outputAssessment.decision==="block";
  await audit(blocked?"gateway.output_blocked":"gateway.completed",{decision:blocked?"block":"allow",stage:"output",model,provider:"openai",output_risk_score:outputAssessment.score,output_findings_count:outputAssessment.findings.length,applied_policy_count:outputAssessment.appliedPolicies.length,input_forwarded_to_model:true,input_retained:false,output_retained:false,provider_response_id:providerData.id??null});
  if(blocked)return reply({...base,decision:"output_blocked",allowed:false,httpStatus:502,model_called:true,input_forwarded_to_model:true,output:null,output_findings:outputAssessment.findings,output_applied_policies:outputAssessment.appliedPolicies,error:"The model response was withheld because it triggered a workspace security policy."},502);
  return reply({...base,decision:"completed",allowed:true,httpStatus:200,model_called:true,input_forwarded_to_model:true,output,output_risk_score:outputAssessment.score,output_findings:outputAssessment.findings,output_applied_policies:outputAssessment.appliedPolicies,provider:"openai",model},200);
 }catch(error){console.error("nexora-gateway error",error);return reply({error:error?.message??"Gateway error"},500);}
});