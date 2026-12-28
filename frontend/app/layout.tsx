import type {Metadata} from 'next';
import './globals.css';
export const metadata:Metadata={title:'OScore — Check Before You Click',description:'Inspect publicly available URL health, page metadata, redirects and product markup. Explainable observations, not a safety guarantee.'};
export default function Layout({children}:{children:React.ReactNode}){return <html lang="en"><body>{children}</body></html>}
