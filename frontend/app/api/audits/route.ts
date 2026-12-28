import {NextRequest, NextResponse} from 'next/server';
const backend=()=>new URL('/v1/audits',process.env.OSCORE_API_URL||'http://127.0.0.1:8000');
export const dynamic='force-dynamic';
export async function POST(req:NextRequest){
  const reader=req.body?.getReader();const chunks:Uint8Array[]=[];let count=0;
  if(!reader)return NextResponse.json({detail:'Missing body'},{status:422});
  try{
    while(true){const item=await reader.read();if(item.done)break; count+=item.value.length;if(count>4096){await reader.cancel();return NextResponse.json({detail:'Request too large'},{status:413})}chunks.push(item.value)}
    const response=await fetch(backend(),{method:'POST',headers:{'Content-Type':'application/json'},body:Buffer.concat(chunks).toString('utf8'),cache:'no-store',signal:AbortSignal.timeout(7000)});
    return NextResponse.json(await response.json(),{status:response.status,headers:{'Cache-Control':'no-store'}});
  }catch{return NextResponse.json({detail:'Audit service unavailable'},{status:503})}
}
