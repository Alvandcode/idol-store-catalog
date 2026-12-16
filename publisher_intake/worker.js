/**
 * Independent Idol Store publisher intake gateway.
 * Dashboard deployment only; no Node.js or Wrangler required.
 * Secret: GITHUB_TOKEN (Issues read/write on catalog repository only).
 * Bindings: PUBLISHER_LIMITER (5 requests / 3600 seconds).
 * Variables: CATALOG_OWNER, CATALOG_REPO, PORTAL_ORIGIN.
 */
const JSON_HEADERS = {"content-type":"application/json; charset=utf-8","cache-control":"no-store","vary":"Origin"};
const REPO_URL = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/?$/;
function reply(status,payload,origin,env){
 const headers={...JSON_HEADERS};
 if(origin&&env.PORTAL_ORIGIN&&origin===env.PORTAL_ORIGIN)headers["access-control-allow-origin"]=env.PORTAL_ORIGIN;
 return new Response(JSON.stringify(payload),{status,headers});
}
export default {
 async fetch(request,env){
  const origin=request.headers.get("Origin")||"";
  if(request.method==="OPTIONS"){
   if(!env.PORTAL_ORIGIN||origin!==env.PORTAL_ORIGIN)return reply(403,{ok:false,error:"origin_not_allowed"},origin,env);
   return new Response(null,{status:204,headers:{"access-control-allow-origin":env.PORTAL_ORIGIN,"access-control-allow-methods":"POST, OPTIONS","access-control-allow-headers":"Content-Type","access-control-max-age":"600","vary":"Origin"}});
  }
  if(request.method!=="POST")return reply(405,{ok:false,error:"method_not_allowed"},origin,env);
  if(origin&&(!env.PORTAL_ORIGIN||origin!==env.PORTAL_ORIGIN))return reply(403,{ok:false,error:"origin_not_allowed"},origin,env);
  if(!env.GITHUB_TOKEN||!env.CATALOG_OWNER||!env.CATALOG_REPO||!env.PUBLISHER_LIMITER||!env.PORTAL_ORIGIN)return reply(503,{ok:false,error:"intake_not_configured"},origin,env);
  const ip=request.headers.get("CF-Connecting-IP")||"unknown";
  let rate;
  try{rate=await env.PUBLISHER_LIMITER.limit({key:ip});}catch(_){return reply(503,{ok:false,error:"rate_limiter_unavailable"},origin,env);}
  if(!rate.success)return reply(429,{ok:false,error:"rate_limited"},origin,env);
  let raw;
  try{raw=await request.text();}catch(_){return reply(400,{ok:false,error:"invalid_body"},origin,env);}
  if(new TextEncoder().encode(raw).length>4096)return reply(413,{ok:false,error:"payload_too_large"},origin,env);
  let data;
  try{data=JSON.parse(raw);}catch(_){return reply(400,{ok:false,error:"invalid_json"},origin,env);}
  if(!data||typeof data!=="object"||Array.isArray(data)||typeof data.repositoryUrl!=="string")return reply(400,{ok:false,error:"repository_url_required"},origin,env);
  if(data.publisherDeclaration!==true||data.understandsReview!==true)return reply(400,{ok:false,error:"publisher_declarations_required"},origin,env);
  const match=data.repositoryUrl.trim().match(REPO_URL);
  if(!match)return reply(400,{ok:false,error:"invalid_repository_url"},origin,env);
  const owner=match[1],repository=match[2].replace(/\.git$/i,"");
  if(!repository||(owner.toLowerCase()===env.CATALOG_OWNER.toLowerCase()&&repository.toLowerCase()===env.CATALOG_REPO.toLowerCase()))return reply(400,{ok:false,error:"invalid_repository_url"},origin,env);
  const canonicalUrl=`https://github.com/${owner}/${repository}`;
  const issueBody=["### Repository URL",canonicalUrl,"","### Publisher declaration","- [x] I am authorized to submit this project and the information is accurate.","- [x] I understand submission does not mean approval or automatic publication.","","این درخواست از طریق درگاه مستقل ناشران Idol Store ثبت شده است. کد مخزن ناشر در این مرحله اجرا نمی‌شود."].join("\\n");
  let ghResponse;
  try{
   ghResponse=await fetch(`https://api.github.com/repos/${encodeURIComponent(env.CATALOG_OWNER)}/${encodeURIComponent(env.CATALOG_REPO)}/issues`,{
    method:"POST",headers:{"authorization":`Bearer ${env.GITHUB_TOKEN}`,"accept":"application/vnd.github+json","content-type":"application/json","x-github-api-version":"2022-11-28","user-agent":"IdolStore-PublisherIntake"},
    body:JSON.stringify({title:`Publisher submission: ${owner}/${repository}`,body:issueBody})
   });
  }catch(_){return reply(502,{ok:false,error:"github_unreachable"},origin,env);}
  if(!ghResponse.ok)return reply(502,{ok:false,error:"submission_service_error"},origin,env);
  let issue;
  try{issue=await ghResponse.json();}catch(_){return reply(502,{ok:false,error:"invalid_submission_response"},origin,env);}
  if(!Number.isInteger(issue.number)||typeof issue.html_url!=="string")return reply(502,{ok:false,error:"invalid_submission_response"},origin,env);
  return reply(201,{ok:true,issueNumber:issue.number,statusUrl:issue.html_url},origin,env);
 }
};
