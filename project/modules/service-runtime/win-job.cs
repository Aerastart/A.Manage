using System;
using System.Runtime.InteropServices;
using System.ComponentModel;
using System.Text;
using System.Threading;
using System.IO;
using Microsoft.Win32.SafeHandles;
public static class ManageOwnedJob {
 const uint CREATE_SUSPENDED=4, CREATE_NO_WINDOW=0x08000000, EXTENDED_STARTUPINFO_PRESENT=0x00080000, STARTF_USESTDHANDLES=0x100, JOB_KILL_ON_CLOSE=0x2000;
 [StructLayout(LayoutKind.Sequential)] struct IO { public ulong a,b,c,d,e,f; }
 [StructLayout(LayoutKind.Sequential)] struct Basic { public long a,b; public uint flags; public UIntPtr min,max; public uint active; public UIntPtr affinity; public uint priority,scheduling; }
 [StructLayout(LayoutKind.Sequential)] struct Extended { public Basic basic; public IO io; public UIntPtr a,b,c,d; }
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct STARTUPINFO { public uint cb;public string reserved,desktop,title;public uint x,y,xsize,ysize,xchars,ychars,fill,flags;public ushort show,res2;public IntPtr res2p,stdin,stdout,stderr; }
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct STARTUPINFOEX { public STARTUPINFO info; public IntPtr attributes; }
 [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES { public uint len;public IntPtr descriptor;public bool inherit; }
 [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr process,thread;public uint pid,tid; }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr attrs,string name);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenJobObject(uint access,bool inherit,string name);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int cls,ref Extended info,uint len);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,uint flags,ref UIntPtr size);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attribute,IntPtr value,UIntPtr size,IntPtr previous,IntPtr returned);
 [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int cls,IntPtr info,uint len,out uint ret);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateProcess(string app,StringBuilder cmd,IntPtr pa,IntPtr ta,bool inher,uint flags,IntPtr env,string cwd,ref STARTUPINFOEX si,out PROCESS_INFORMATION pi);
 [DllImport("kernel32.dll",SetLastError=true)] static extern uint ResumeThread(IntPtr t);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateProcess(IntPtr p,uint exit);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr p);
 [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr GetStdHandle(int id);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetHandleInformation(IntPtr handle,uint mask,uint flags);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool CreatePipe(out IntPtr read,out IntPtr write,ref SECURITY_ATTRIBUTES attrs,uint size);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr process,out uint code);
 static void Must(bool ok){if(!ok)throw new Win32Exception(Marshal.GetLastWin32Error());}
 static int[] ReadMembers(IntPtr job){
  int size=8+4096*IntPtr.Size;IntPtr buf=Marshal.AllocHGlobal(size);
  try {
   uint returned;Must(QueryInformationJobObject(job,3,buf,(uint)size,out returned));
   int count=Marshal.ReadInt32(buf,4);if(count<0||count>4096||Marshal.ReadInt32(buf,0)!=count)throw new InvalidOperationException("Job membership incomplete");
   int[] ids=new int[count];for(int i=0;i<count;i++)ids[i]=checked((int)Marshal.ReadIntPtr(buf,8+i*IntPtr.Size).ToInt64());return ids;
  }finally{Marshal.FreeHGlobal(buf);}
 }
 public static string Members(string name){
  IntPtr job=OpenJobObject(4,false,name);if(job==IntPtr.Zero){if(Marshal.GetLastWin32Error()==2)return "missing";throw new Win32Exception(Marshal.GetLastWin32Error());}
  try{return string.Join(",",ReadMembers(job));}finally{CloseHandle(job);}
 }
 static void Pipe(out IntPtr read,out IntPtr write){SECURITY_ATTRIBUTES sa=new SECURITY_ATTRIBUTES();sa.len=(uint)Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));sa.inherit=true;Must(CreatePipe(out read,out write,ref sa,0));Must(SetHandleInformation(read,1,0));}
 static Thread Drain(IntPtr read,TextWriter writer){
  Thread thread=new Thread(delegate(){
   try{
    using(var stream=new FileStream(new SafeFileHandle(read,true),FileAccess.Read))
    using(var reader=new StreamReader(stream,Encoding.UTF8,true,1024)){
     char[] buffer=new char[1024];int count;bool connected=true;
     while((count=reader.Read(buffer,0,buffer.Length))>0){
      if(connected)try{writer.Write(buffer,0,count);writer.Flush();}catch{connected=false;}
      // Continue draining even if the management UI exited and its stdout pipe closed.
     }
    }
   }catch{}
  });thread.IsBackground=true;thread.Start();return thread;
 }
 public static int Launch(string name,string app,string cmd,string cwd,string nonce){
  IntPtr job=CreateJobObject(IntPtr.Zero,name);if(job==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
  int last=Marshal.GetLastWin32Error();if(last==183){CloseHandle(job);throw new InvalidOperationException("Job already exists");}
  PROCESS_INFORMATION pi=new PROCESS_INFORMATION();bool created=false,attributesInitialized=false;IntPtr attributes=IntPtr.Zero,jobList=IntPtr.Zero;IntPtr outRead=IntPtr.Zero,outWrite=IntPtr.Zero,errRead=IntPtr.Zero,errWrite=IntPtr.Zero;Thread outDrain=null,errDrain=null;
  try{
   Extended info=new Extended();info.basic.flags=JOB_KILL_ON_CLOSE;Must(SetInformationJobObject(job,9,ref info,(uint)Marshal.SizeOf(typeof(Extended))));
   STARTUPINFOEX si=new STARTUPINFOEX();si.info.cb=(uint)Marshal.SizeOf(typeof(STARTUPINFOEX));si.info.flags=STARTF_USESTDHANDLES;si.info.stdin=GetStdHandle(-10);Pipe(out outRead,out outWrite);Pipe(out errRead,out errWrite);si.info.stdout=outWrite;si.info.stderr=errWrite;
   Must(SetHandleInformation(si.info.stdin,1,1));
   UIntPtr size=UIntPtr.Zero;InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size);attributes=Marshal.AllocHGlobal(checked((int)size.ToUInt64()));Must(InitializeProcThreadAttributeList(attributes,1,0,ref size));attributesInitialized=true;si.attributes=attributes;
   jobList=Marshal.AllocHGlobal(IntPtr.Size);Marshal.WriteIntPtr(jobList,job);
   // PROC_THREAD_ATTRIBUTE_JOB_LIST: atomic membership at process creation; no orphan suspended process window.
   Must(UpdateProcThreadAttribute(attributes,0,new IntPtr(0x0002000D),jobList,new UIntPtr((uint)IntPtr.Size),IntPtr.Zero,IntPtr.Zero));
   Must(CreateProcess(null,new StringBuilder(cmd),IntPtr.Zero,IntPtr.Zero,true,CREATE_SUSPENDED|CREATE_NO_WINDOW|EXTENDED_STARTUPINFO_PRESENT,IntPtr.Zero,cwd,ref si,out pi));created=true;CloseHandle(outWrite);outWrite=IntPtr.Zero;CloseHandle(errWrite);errWrite=IntPtr.Zero;
   if(Array.IndexOf(ReadMembers(job),checked((int)pi.pid))<0)throw new InvalidOperationException("Atomic Job membership missing");
   if(ResumeThread(pi.thread)==0xffffffff)throw new Win32Exception(Marshal.GetLastWin32Error());
   Console.WriteLine("AMJOB_READY_"+nonce+" "+pi.pid);Console.Out.Flush();
   outDrain=Drain(outRead,Console.Out);outRead=IntPtr.Zero;errDrain=Drain(errRead,Console.Error);errRead=IntPtr.Zero;
   // A root wrapper may exit before owned children. The host remains independent of
   // the manager and keeps the Job handle open until its entire tree exits.
   while(ReadMembers(job).Length>0)Thread.Sleep(200);
   outDrain.Join(1000);errDrain.Join(1000);uint code;Must(GetExitCodeProcess(pi.process,out code));return code>int.MaxValue?1:(int)code;
  }finally{
   if(created){CloseHandle(pi.thread);CloseHandle(pi.process);}
   if(attributesInitialized)DeleteProcThreadAttributeList(attributes);if(attributes!=IntPtr.Zero)Marshal.FreeHGlobal(attributes);if(jobList!=IntPtr.Zero)Marshal.FreeHGlobal(jobList);
   if(outRead!=IntPtr.Zero)CloseHandle(outRead);if(outWrite!=IntPtr.Zero)CloseHandle(outWrite);if(errRead!=IntPtr.Zero)CloseHandle(errRead);if(errWrite!=IntPtr.Zero)CloseHandle(errWrite);
   CloseHandle(job);
  }
 }
}
