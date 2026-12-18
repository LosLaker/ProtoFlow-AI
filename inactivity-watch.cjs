'use strict';
class InactivityWatch{
 constructor({milliseconds,onTimeout,setTimer=setTimeout,clearTimer=clearTimeout}){Object.assign(this,{milliseconds,onTimeout,setTimer,clearTimer});this.timer=null;this.stopped=false;this.touch()}
 touch(){if(this.stopped)return;if(this.timer!==null)this.clearTimer(this.timer);this.timer=this.setTimer(()=>{if(this.stopped)return;this.stopped=true;this.timer=null;this.onTimeout()},this.milliseconds)}
 stop(){this.stopped=true;if(this.timer!==null)this.clearTimer(this.timer);this.timer=null}
}
module.exports={InactivityWatch};
