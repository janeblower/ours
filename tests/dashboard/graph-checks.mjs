// In-page geometry helpers for the config graph, installed through Runtime.evaluate.
// Everything is measured in client pixels from the rendered DOM and SVG.
export const installGraphChecks = `window.__g={
  rect:id=>graphView.el.get(id).getBoundingClientRect(),
  overlap:(a,b)=>a.left<b.right-1&&b.left<a.right-1&&a.top<b.bottom-1&&b.top<a.bottom-1,
  noOverlap(){const items=[...document.querySelectorAll("#graph-world .gcard,#graph-world .gblock")].map(e=>[e,e.getBoundingClientRect()]);
    return items.every(([a,ra])=>items.every(([b,rb])=>a===b||a.contains(b)||b.contains(a)||!this.overlap(ra,rb)));},
  avoidsCards(){return [...document.querySelectorAll("#graph-world .edge-line:not(.k-cand)")].every(p=>{
    const m=p.getScreenCTM(),length=p.getTotalLength(),ends=[p.dataset.from,p.dataset.to];
    const boxes=[...document.querySelectorAll("#graph-world .gcard,#graph-world .grow")].filter(e=>!ends.includes(e.dataset.node)).map(e=>e.getBoundingClientRect());
    for(let d=4;d<length-4;d+=3){const q=p.getPointAtLength(d),s=new DOMPoint(q.x,q.y).matrixTransform(m);
      if(boxes.some(r=>s.x>r.left+2&&s.x<r.right-2&&s.y>r.top+2&&s.y<r.bottom-2))return false;}
    return true;});},
  columnsInOrder(){const nodes=[...graphView.nodes.values()].filter(n=>graphView.el.has(n.id)),r=n=>this.rect(n.id);
    const ins=nodes.filter(n=>n.kind==="inbound").map(r),rows=nodes.filter(n=>n.section==="route"&&["rule","final"].includes(n.kind)).map(r),out=nodes.filter(n=>n.area==="exit").map(r);
    return Math.max(...ins.map(b=>b.right))<Math.min(...rows.map(b=>b.left))&&Math.max(...rows.map(b=>b.right))<Math.min(...out.map(b=>b.left));},
  containersFirst(){return [...graphView.nodes.values()].filter(n=>n.group&&graphView.el.has(n.id)).every(g=>g.members.filter(m=>graphView.el.has(m.to)).every(m=>{
    const a=this.rect(g.id),b=this.rect(m.to);return a.right<=b.left||(Math.abs(a.left-b.left)<1&&a.bottom<=b.top);}));},
  edgeRendered(from,to,kind){return [...document.querySelectorAll("#graph-world .edge-line")].some(p=>p.dataset.from===from&&p.dataset.to===to&&(!kind||p.dataset.kind===kind));},
  allEdgesRendered(){return graphView.edges.every(e=>!graphView.el.has(e.from)||(e.to!=="dns-entry"&&!graphView.el.has(e.to))||this.edgeRendered(e.from,e.to));}
};true`;
