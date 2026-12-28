import {NextResponse} from 'next/server';
export const dynamic='force-dynamic';
export async function GET(_:Request,{params}:{params:Promise<{id:string}>}){
  const {id}=await params;
  if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id))return NextResponse.json({detail:'Report not found'},{status:404});
  try{const res=await fetch(new URL('/v1/audits/'+id,process.env.OSCORE_API_URL||'http://127.0.0.1:8000'),{cache:'no-store',signal:AbortSignal.timeout(7000)});
    return NextResponse.json(await res.json(),{status:res.status,headers:{'Cache-Control':'no-store'}});
  }catch{return NextResponse.json({detail:'Audit service unavailable'},{status:503})}
}
