"use strict";
const toggle=document.querySelector(".nav-toggle"),menu=document.querySelector(".nav-menu");
function closeMenu(){menu.classList.remove("open");toggle.setAttribute("aria-expanded","false")}
toggle.addEventListener("click",()=>{const open=menu.classList.toggle("open");toggle.setAttribute("aria-expanded",String(open))});
menu.addEventListener("click",event=>{if(event.target.closest("a"))closeMenu()});
document.addEventListener("keydown",event=>{if(event.key==="Escape"&&menu.classList.contains("open")){closeMenu();toggle.focus()}});
const mobile=matchMedia("(max-width: 768px)");mobile.addEventListener("change",closeMenu);
document.querySelectorAll(".copy").forEach(button=>button.addEventListener("click",async()=>{
 const code=button.parentElement.querySelector("code").textContent;let copied=false;
 try{await navigator.clipboard.writeText(code);copied=true}catch{
 const field=document.createElement("textarea");field.value=code;field.style.position="fixed";field.style.opacity="0";document.body.append(field);field.select();try{copied=document.execCommand("copy")}catch{}field.remove();button.focus();
 }
 button.textContent=copied?"Copied":"Select text";setTimeout(()=>{button.textContent="Copy"},1600);
}));
// Autoplay only in view; preserve user pauses and the system reduced-motion preference.
const motion=matchMedia("(prefers-reduced-motion: reduce)");
const videos=[...document.querySelectorAll("video")];
const visible=new Set(), manuallyPaused=new WeakSet(), automaticPauses=new WeakSet();
function pauseAutomatically(video){if(!video.paused){automaticPauses.add(video);video.pause()}}
function refreshPlayback(video){
 if(document.hidden||!visible.has(video)){pauseAutomatically(video);return}
 if(!motion.matches&&!manuallyPaused.has(video))video.play().catch(()=>{});
}
for(const video of videos){
 video.addEventListener("pause",()=>{if(automaticPauses.delete(video))return;manuallyPaused.add(video)});
 video.addEventListener("play",()=>{manuallyPaused.delete(video)});
}
if("IntersectionObserver" in window){
 const observer=new IntersectionObserver(entries=>{for(const entry of entries){const video=entry.target;if(entry.isIntersecting&&entry.intersectionRatio>=0.25)visible.add(video);else visible.delete(video);refreshPlayback(video)}},{threshold:[0,0.25]});
 videos.forEach(video=>observer.observe(video));
}
document.addEventListener("visibilitychange",()=>videos.forEach(refreshPlayback));
motion.addEventListener("change",()=>{for(const video of videos){if(motion.matches)pauseAutomatically(video);else refreshPlayback(video)}});
