// SPDX-License-Identifier: Apache-2.0
// Windows installer filesystem capabilities. This is not a general file API.
// Every descendant is opened/created relative to its already-held physical
// parent. No path-based overwrite, deletion or rename is used by the engine.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AgentBridge.Installation {
    public sealed class NativeFailure : IOException {
        public int Win32 { get; }
        internal NativeFailure(string operation, int error)
            : base(operation + " refused (Win32 " + error + ")") { Win32 = error; }
    }
    public sealed class Pin : IDisposable {
        internal SafeFileHandle Handle;
        internal readonly bool Directory, CanDelete, ExclusiveRead, AttributeOnly;
        internal readonly uint Volume;
        internal readonly ulong Id;
        internal bool Created, InstallerLock;
        public string Path { get; internal set; }
        public FileStream Stream { get; private set; }
        internal Pin(string path, SafeFileHandle handle, bool dir, bool delete, bool created, bool write, bool exclusiveRead, bool attributeOnly=false) {
            Path=path; Handle=handle; Directory=dir; CanDelete=delete; Created=created; ExclusiveRead=exclusiveRead; AttributeOnly=attributeOnly;
            try {
                var info=FileSystem.Info(handle,dir);
                Volume=info.Volume; Id=((ulong)info.IndexHigh<<32)|info.IndexLow;
                if(attributeOnly && (dir || write || delete || exclusiveRead))
                    throw new IOException("Identity pin refuses data, delete or exclusive access");
                if (!dir && !attributeOnly) Stream=new FileStream(handle,write?FileAccess.ReadWrite:FileAccess.Read,exclusiveRead?1:65536,false);
            } catch { handle.Dispose(); throw; }
        }
        public void Check() {
            var info=FileSystem.Info(Handle,Directory);
            if (info.Volume!=Volume || (((ulong)info.IndexHigh<<32)|info.IndexLow)!=Id)
                throw new IOException("Physical installer identity changed");
        }
        public void Dispose() {
            if(Stream!=null) Stream.Dispose();
            Handle.Dispose();
        }
    }

    // One attributes-only handle for an owned object. It records
    // volume, file index and directory type. FileSystem.Dispose does not close it.
    public sealed class IdentityWitness : IDisposable {
        SafeFileHandle handle;
        readonly uint volume;
        readonly ulong id;
        readonly bool directory;
        internal IdentityWitness(SafeFileHandle opened,bool directory,uint volume,ulong id) {
            handle=opened; this.directory=directory; this.volume=volume; this.id=id;
        }
        static ulong Index(FileSystem.FileInformation info) {
            return ((ulong)info.IndexHigh<<32)|info.IndexLow;
        }
        public void Check(Pin pin,Pin expectedDirectory) {
            if(handle==null||handle.IsClosed||handle.IsInvalid)
                throw new IOException("Identity witness is closed");
            if(pin==null||pin.Directory!=directory)
                throw new IOException("Exact deletion pin required");
            if(expectedDirectory==null||!expectedDirectory.Directory)
                throw new IOException("Expected installer directory required");
            var live=FileSystem.Info(handle,directory);
            if(live.Volume!=volume||Index(live)!=id)
                throw new IOException("Physical installer identity changed");
            var opened=FileSystem.Info(pin.Handle,directory);
            if(opened.Volume!=volume||Index(opened)!=id)
                throw new IOException("Physical installer identity changed");
            pin.Check();
            FileSystem.Info(expectedDirectory.Handle,true);
            expectedDirectory.Check();
            if(!directory) {
                string parent=System.IO.Path.GetDirectoryName(pin.Path);
                if(parent==null||!String.Equals(parent,expectedDirectory.Path,StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Deletion target left its expected directory");
            } else if(!String.Equals(pin.Path,expectedDirectory.Path,StringComparison.OrdinalIgnoreCase)) {
                throw new IOException("Directory deletion target is not the expected directory");
            }
        }
        public void Dispose() {
            var owned=handle; handle=null;
            if(owned!=null) owned.Dispose();
        }
    }

    // A receipt is issued only after the exact child exits and its private Job drains.
    public sealed class ChildReceipt {
        public uint ProcessId { get; }
        public uint ExitCode { get; }
        public bool TimedOut { get; }
        internal ChildReceipt(uint pid,uint code,bool timedOut) {
            ProcessId=pid; ExitCode=code; TimedOut=timedOut;
        }
    }

    public sealed class FileSystem : IDisposable {
        const uint ReadData=1, WriteData=2, Traverse=32, ReadAttributes=128,
            DeleteAccess=0x10000, Synchronize=0x100000, GenericRead=0x80000000,
            GenericWrite=0x40000000;
        const uint FileOpen=1, FileCreate=2, DirectoryFile=1, NonDirectoryFile=0x40,
            Synchronous=0x20, OpenReparse=0x00200000;
        const uint ShareRead=1, ShareWrite=2, ShareDelete=4, ObjCaseInsensitive=0x40, ObjDontReparse=0x1000;
        const int StatusNoMoreFiles=unchecked((int)0x80000006);
        const int MaxEntries=40005, MaxPins=60064;
        readonly Dictionary<string,Pin> pins=new Dictionary<string,Pin>(StringComparer.OrdinalIgnoreCase);
        bool disposed;

        [StructLayout(LayoutKind.Sequential)]
        internal struct FileInformation {
            internal uint Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME Creation,Access,Write;
            internal uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct UnicodeString { public ushort Length,MaximumLength; public IntPtr Buffer; }
        [StructLayout(LayoutKind.Sequential)]
        struct ObjectAttributes {
            public int Length; public IntPtr RootDirectory,ObjectName;
            public uint Attributes; public IntPtr SecurityDescriptor,SecurityQualityOfService;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct IoStatus { public IntPtr Status; public UIntPtr Information; }
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,
            uint disposition,uint flags,IntPtr template);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern IntPtr ReOpenFile(SafeFileHandle original,uint access,uint share,uint flags);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]
        static extern uint GetDriveTypeW(string root);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool GetVolumeInformationByHandleW(SafeFileHandle handle,StringBuilder volumeName,
            uint volumeLength,out uint serial,out uint maxComponent,out uint flags,StringBuilder fsName,uint fsLength);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle,StringBuilder path,uint length,uint flags);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle handle,out FileInformation info);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern uint GetFileType(SafeFileHandle handle);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandleEx(SafeFileHandle handle,int kind,out uint info,uint size);
        [DllImport("ntdll.dll")]
        static extern uint RtlNtStatusToDosError(int status);
        [DllImport("ntdll.dll")]
        static extern int NtCreateFile(out IntPtr handle,uint access,ref ObjectAttributes attributes,
            out IoStatus io,IntPtr allocation,uint fileAttributes,uint share,uint disposition,
            uint options,IntPtr ea,uint eaLength);
        [DllImport("ntdll.dll")]
        static extern int NtSetInformationFile(SafeFileHandle handle,out IoStatus io,IntPtr buffer,
            uint length,int kind);
        [DllImport("ntdll.dll")]
        static extern int NtQueryDirectoryFile(SafeFileHandle handle,IntPtr ev,IntPtr apc,IntPtr context,
            out IoStatus io,IntPtr buffer,uint size,int kind,byte single,IntPtr name,byte restart);

        // Qualification-only native child capability. The installer actions do not
        // invoke it. Use the same owned Job and explicit inheritance principles as
        // the Rust process owner, with a single read-only pinned input.
        const uint ChildTimeoutExit=0xAB01;
        const uint WaitObject=0, WaitTimeout=258;
        const uint CreateSuspended=4, CreateNoWindow=0x08000000,
            ExtendedStartupInfoPresent=0x00080000, CreateUnicodeEnvironment=0x400;
        const uint StartUseStdHandles=0x100, KillOnJobClose=0x2000;
        const uint AttributeHandleList=0x00020002, AttributeJobList=0x0002000D;
        [StructLayout(LayoutKind.Sequential)]
        struct StartupInfo {
            public uint cb;
            public IntPtr reserved,desktop,title;
            public uint x,y,xSize,ySize,xChars,yChars,fill,flags;
            public ushort show,reserved2;
            public IntPtr reservedBytes,input,output,error;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct StartupInfoEx { public StartupInfo Startup; public IntPtr Attributes; }
        [StructLayout(LayoutKind.Sequential)]
        struct ProcessInfo { public IntPtr Process,Thread; public uint ProcessId,ThreadId; }
        [StructLayout(LayoutKind.Sequential)]
        struct BasicLimits {
            public long ProcessTime,JobTime;
            public uint Flags;
            public UIntPtr MinWorkingSet,MaxWorkingSet;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint Priority,SchedulingClass;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct JobLimits {
            public BasicLimits Basic;
            public ulong ReadOperations,WriteOperations,OtherOperations,ReadBytes,WriteBytes,OtherBytes;
            public UIntPtr ProcessMemory,JobMemory,PeakProcessMemory,PeakJobMemory;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct JobAccounting {
            public long UserTime,KernelTime,PeriodUserTime,PeriodKernelTime;
            public uint PageFaults,TotalProcesses,ActiveProcesses,TerminatedProcesses;
        }
        [DllImport("kernel32.dll")]
        static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool DuplicateHandle(IntPtr sourceProcess,SafeFileHandle source,IntPtr targetProcess,
            out SafeFileHandle target,uint access,bool inherit,uint options);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateJobObjectW(IntPtr security,string name);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool SetInformationJobObject(SafeFileHandle job,int kind,ref JobLimits info,uint size);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool QueryInformationJobObject(SafeFileHandle job,int kind,out JobAccounting info,uint size,IntPtr returned);
        [DllImport("kernel32.dll",EntryPoint="QueryInformationJobObject",SetLastError=true)]
        static extern bool QueryJobLimits(SafeFileHandle job,int kind,out JobLimits info,uint size,IntPtr returned);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool TerminateJobObject(SafeFileHandle job,uint code);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool TerminateProcess(SafeFileHandle process,uint code);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,uint flags,ref UIntPtr size);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,UIntPtr attribute,
            IntPtr value,UIntPtr size,IntPtr previous,IntPtr returned);
        [DllImport("kernel32.dll")]
        static extern void DeleteProcThreadAttributeList(IntPtr list);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool CreateProcessW(string application,StringBuilder command,IntPtr processSecurity,
            IntPtr threadSecurity,bool inherit,uint flags,IntPtr environment,string directory,
            ref StartupInfoEx startup,out ProcessInfo info);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern uint WaitForSingleObject(SafeFileHandle handle,uint milliseconds);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern uint WaitForMultipleObjects(uint count,IntPtr[] handles,bool waitAll,uint milliseconds);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateEventW(IntPtr security,bool manualReset,bool initialState,string name);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetExitCodeProcess(SafeFileHandle process,out uint code);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool IsProcessInJob(SafeFileHandle process,SafeFileHandle job,out bool member);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool QueryFullProcessImageNameW(SafeFileHandle process,uint flags,StringBuilder image,ref uint size);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern uint ResumeThread(SafeFileHandle thread);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool SetFilePointerEx(SafeFileHandle file,long distance,out long position,uint method);

        static NativeFailure ChildFailure(string operation) { return new NativeFailure(operation,Marshal.GetLastWin32Error()); }
        static SafeFileHandle InheritableCopy(SafeFileHandle original) {
            var self=GetCurrentProcess();
            if(!DuplicateHandle(self,original,self,out var copy,0,true,2))
                throw ChildFailure("Child handle duplication");
            if(copy.IsInvalid){copy.Dispose();throw new IOException("Invalid child handle duplicate");}
            return copy;
        }
        static long OwnedHandleValue(SafeFileHandle handle) {
            long value=handle.DangerousGetHandle().ToInt64();
            if(value<=0) throw new IOException("Managed launch handle is not inheritable");
            return value;
        }
        static string QuoteArgument(string value) {
            if(value==null||value.IndexOf('\0')>=0)throw new IOException("Invalid child argument");
            var text=new StringBuilder().Append('"');
            int slashes=0;
            foreach(char c in value) {
                if(c=='\\'){slashes++;continue;}
                text.Append('\\',c=='"'?2*slashes+1:slashes).Append(c);slashes=0;
            }
            return text.Append('\\',2*slashes).Append('"').ToString();
        }
        static uint JobActive(SafeFileHandle job) {
            if(!QueryInformationJobObject(job,1,out var info,(uint)Marshal.SizeOf<JobAccounting>(),IntPtr.Zero))
                throw ChildFailure("Child Job accounting");
            return info.ActiveProcesses;
        }
        static bool ChildDrained(SafeFileHandle process,SafeFileHandle job,int milliseconds) {
            var elapsed=System.Diagnostics.Stopwatch.StartNew();
            do {
                uint state=WaitForSingleObject(process,0);
                if(state!=WaitObject&&state!=WaitTimeout)throw ChildFailure("Child wait");
                if(state==WaitObject&&JobActive(job)==0)return true;
                if(elapsed.ElapsedMilliseconds>=milliseconds)return false;
                System.Threading.Thread.Sleep(10);
            } while(true);
        }
        static void StopChild(SafeFileHandle process,SafeFileHandle job) {
            if(!TerminateJobObject(job,ChildTimeoutExit)&&!ChildDrained(process,job,0))
                throw ChildFailure("Child Job termination");
            if(!ChildDrained(process,job,5000))
                throw new IOException("Child Job cleanup unconfirmed");
        }
        static void RewindChildInput(Pin input) {
            // FileStream can maintain a logical offset separately from the
            // kernel file pointer inherited through DuplicateHandle.
            input.Stream.Position=0;
            if(!SetFilePointerEx(input.Handle,0,out long position,0)||position!=0)
                throw ChildFailure("Child input rewind");
        }
        public void RequireOwnedPin(Pin pin) {
            if(disposed||pin==null||!pins.TryGetValue(pin.Path,out var owner)||!Object.ReferenceEquals(owner,pin))
                throw new IOException("Exact owned installer pin required");
            pin.Check();
        }
        void AssertIdentityPin(Pin pin) {
            RequireOwnedPin(pin);
            if(!pin.AttributeOnly||pin.Directory||pin.CanDelete||pin.ExclusiveRead||pin.Created||
                pin.InstallerLock||pin.Stream!=null||pin.Id==0)
                throw new IOException("Identity pin is not an owned attribute handle");
        }

        // The final literal argv item is the inherited handle number. Only a
        // child using that actual handle, not reopening a supplied path, receives
        // the input. Parent must not concurrently use this FileSystem or stream:
        // DuplicateHandle shares the file pointer. This is not a sandbox or an
        // authenticated startup protocol; callers must already trust the image.
        public ChildReceipt RunRestrictedChild(Pin image,Pin directory,Pin input,string[] args,int timeoutMs) {
            if(IntPtr.Size!=8||timeoutMs<1||timeoutMs>30000||args==null||args.Length>64)
                throw new IOException("Invalid restricted child request");
            RequireOwnedPin(image);RequireOwnedPin(directory);RequireOwnedPin(input);
            if(image.Directory||image.ExclusiveRead||image.CanDelete||image.AttributeOnly||image.Stream.CanWrite||
                !image.Path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)||!directory.Directory||
                !input.ExclusiveRead||input.Stream.CanWrite||input.Directory)
                throw new IOException("Incompatible restricted child pins");
            CheckAll();
            RewindChildInput(input);
            using var job=CreateJobObjectW(IntPtr.Zero,null);
            if(job.IsInvalid)throw ChildFailure("Child Job creation");
            var limits=new JobLimits();limits.Basic.Flags=KillOnJobClose;
            if(!SetInformationJobObject(job,9,ref limits,(uint)Marshal.SizeOf<JobLimits>()))
                throw ChildFailure("Child Job limits");
            using var nul=CreateFileW("NUL",GenericRead|GenericWrite,ShareRead|ShareWrite,
                IntPtr.Zero,3,0,IntPtr.Zero);
            if(nul.IsInvalid)throw ChildFailure("Child NUL stream");
            using var childNul=InheritableCopy(nul);
            using var childInput=InheritableCopy(input.Handle);
            var command=new StringBuilder(QuoteArgument(image.Path));
            foreach(var arg in args)command.Append(' ').Append(QuoteArgument(arg));
            command.Append(' ').Append(childInput.DangerousGetHandle().ToInt64().ToString(System.Globalization.CultureInfo.InvariantCulture));
            if(command.Length>=32766)throw new IOException("Restricted child command too long");

            // Do not inherit the calling process's environment or standard I/O.
            var windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if(String.IsNullOrEmpty(windows))throw new IOException("Windows directory unavailable");
            var environment="APPDATA="+directory.Path+"\0HOME="+directory.Path+"\0LOCALAPPDATA="+directory.Path+
                "\0POWERSHELL_TELEMETRY_OPTOUT=1\0PSModuleAnalysisCachePath="+System.IO.Path.Combine(directory.Path,"module-cache")+
                "\0SystemRoot="+windows+"\0TEMP="+directory.Path+"\0TMP="+directory.Path+
                "\0USERPROFILE="+directory.Path+"\0WINDIR="+windows+"\0\0";
            IntPtr attributes=IntPtr.Zero,handleList=IntPtr.Zero,jobList=IntPtr.Zero,env=IntPtr.Zero;
            bool initialized=false;
            ProcessInfo child=default;
            try {
                UIntPtr size=UIntPtr.Zero;
                InitializeProcThreadAttributeList(IntPtr.Zero,2,0,ref size);
                if(size.ToUInt64()==0||size.ToUInt64()>65536)throw ChildFailure("Child attribute sizing");
                attributes=Marshal.AllocHGlobal((int)size.ToUInt64());
                if(!InitializeProcThreadAttributeList(attributes,2,0,ref size))
                    throw ChildFailure("Child attribute initialization");
                initialized=true;
                handleList=Marshal.AllocHGlobal(2*IntPtr.Size);
                Marshal.WriteIntPtr(handleList,0,childInput.DangerousGetHandle());
                Marshal.WriteIntPtr(handleList,IntPtr.Size,childNul.DangerousGetHandle());
                jobList=Marshal.AllocHGlobal(IntPtr.Size);
                Marshal.WriteIntPtr(jobList,job.DangerousGetHandle());
                if(!UpdateProcThreadAttribute(attributes,0,new UIntPtr(AttributeHandleList),handleList,
                    new UIntPtr((uint)(2*IntPtr.Size)),IntPtr.Zero,IntPtr.Zero)||
                    !UpdateProcThreadAttribute(attributes,0,new UIntPtr(AttributeJobList),jobList,
                    new UIntPtr((uint)IntPtr.Size),IntPtr.Zero,IntPtr.Zero))
                    throw ChildFailure("Child restricted attributes");
                env=Marshal.StringToHGlobalUni(environment);
                var startup=new StartupInfoEx();
                startup.Startup.cb=(uint)Marshal.SizeOf<StartupInfoEx>();
                startup.Startup.flags=StartUseStdHandles;
                startup.Startup.input=startup.Startup.output=startup.Startup.error=childNul.DangerousGetHandle();
                startup.Attributes=attributes;
                if(!CreateProcessW(image.Path,command,IntPtr.Zero,IntPtr.Zero,true,
                    CreateSuspended|CreateNoWindow|ExtendedStartupInfoPresent|CreateUnicodeEnvironment,
                    env,directory.Path,ref startup,out child))
                    throw ChildFailure("Restricted child creation");
            } finally {
                if(initialized)DeleteProcThreadAttributeList(attributes);
                if(attributes!=IntPtr.Zero)Marshal.FreeHGlobal(attributes);
                if(handleList!=IntPtr.Zero)Marshal.FreeHGlobal(handleList);
                if(jobList!=IntPtr.Zero)Marshal.FreeHGlobal(jobList);
                if(env!=IntPtr.Zero)Marshal.FreeHGlobal(env);
            }
            using var process=new SafeFileHandle(child.Process,true);
            using var thread=new SafeFileHandle(child.Thread,true);
            // The parent's inheritable duplicates are closed before resuming.
            childInput.Dispose();childNul.Dispose();
            bool drained=false,inJob=false;
            try {
                if(!IsProcessInJob(process,job,out bool member)||!member)
                    throw new IOException("Restricted child Job membership unconfirmed");
                inJob=true;
                var mapped=new StringBuilder(32768);uint length=(uint)mapped.Capacity;
                if(!QueryFullProcessImageNameW(process,0,mapped,ref length)||
                    !String.Equals(mapped.ToString(),image.Path,StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Restricted child image differs from pin");
                CheckAll();
                if(ResumeThread(thread)!=1)throw ChildFailure("Restricted child resume");
                bool timedOut=!ChildDrained(process,job,timeoutMs);
                if(timedOut)StopChild(process,job);
                drained=true;
                if(!GetExitCodeProcess(process,out uint code))throw ChildFailure("Child exact exit code");
                RewindChildInput(input);CheckAll();
                return new ChildReceipt(child.ProcessId,code,timedOut);
            } finally {
                // No receipt on uncertainty. Kill-on-close is the final fallback,
                // not a substitute for the verified empty Job and exact exit.
                if(!drained) {
                    if(!inJob) {
                        uint state=WaitForSingleObject(process,0);
                        if(state!=WaitObject&&state!=WaitTimeout)throw ChildFailure("Child wait");
                        if(state==WaitTimeout&&!TerminateProcess(process,ChildTimeoutExit)) {
                            int error=Marshal.GetLastWin32Error();
                            if(WaitForSingleObject(process,0)!=WaitObject)
                                throw new NativeFailure("Child process termination",error);
                        }
                    }
                    StopChild(process,job);
                }
            }
        }

        // Actual GUI launch. Caller arguments come first and must not name the
        // lock or database. Append --managed-lease, that pin's identity, and the
        // inherited lock, core, and ready handles. The ready event is an anonymous
        // manual-reset Win32 event in the explicit handle list. NUL stdio, no
        // console, suspended exact image and Job. The caller environment is kept.
        // Timeout or exit before ready stops this exact Job and refuses. Kill-on-close
        // is cleared only after the ready event while the process is still alive.
        // The parent lock stays open until the caller disposes that pin. The child
        // keeps its duplicated handles after detach.
        public uint RunManagedLaunch(Pin image,Pin directory,Pin lease,Pin core,string[] args,int timeoutMs) {
            if(IntPtr.Size!=8||timeoutMs<1||timeoutMs>30000||args==null||args.Length>64)
                throw new IOException("Invalid managed launch request");
            if(args.Any(arg => arg=="--managed-lease"||arg=="--managed-core"||arg=="--managed-ready"))
                throw new IOException("Managed launch handles are supplied by the transport");
            RequireOwnedPin(image);RequireOwnedPin(directory);RequireOwnedPin(lease);AssertIdentityPin(core);
            if(image.Directory||image.ExclusiveRead||image.CanDelete||image.AttributeOnly||image.Stream==null||image.Stream.CanWrite||
                !image.Path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)||!directory.Directory||
                !lease.InstallerLock||lease.Directory||lease.ExclusiveRead||lease.CanDelete||lease.AttributeOnly||
                lease.Stream==null||!lease.Stream.CanWrite||lease.Id==0||
                Object.ReferenceEquals(lease,core)||Object.ReferenceEquals(image,core))
                throw new IOException("Incompatible managed launch pins");
            foreach(var arg in args){
                if(String.Equals(arg,lease.Path,StringComparison.OrdinalIgnoreCase)||
                    String.Equals(arg,core.Path,StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Managed launch refuses lock or database path arguments");
            }
            CheckAll();
            using var job=CreateJobObjectW(IntPtr.Zero,null);
            if(job.IsInvalid)throw ChildFailure("Child Job creation");
            var limits=new JobLimits();limits.Basic.Flags=KillOnJobClose;
            if(!SetInformationJobObject(job,9,ref limits,(uint)Marshal.SizeOf<JobLimits>()))
                throw ChildFailure("Child Job limits");
            using var nul=CreateFileW("NUL",GenericRead|GenericWrite,ShareRead|ShareWrite,
                IntPtr.Zero,3,0,IntPtr.Zero);
            if(nul.IsInvalid)throw ChildFailure("Child NUL stream");
            using var childNul=InheritableCopy(nul);
            using var childLease=InheritableCopy(lease.Handle);
            using var childCore=InheritableCopy(core.Handle);
            using var ready=CreateEventW(IntPtr.Zero,true,false,null);
            if(ready.IsInvalid)throw ChildFailure("Managed ready event");
            using var childReady=InheritableCopy(ready);
            long leaseValue=OwnedHandleValue(childLease),coreValue=OwnedHandleValue(childCore),readyValue=OwnedHandleValue(childReady);
            long nulValue=childNul.DangerousGetHandle().ToInt64();
            if(leaseValue==coreValue||leaseValue==readyValue||coreValue==readyValue||
                nulValue==leaseValue||nulValue==coreValue||nulValue==readyValue)
                throw new IOException("Managed launch handles are not distinct");
            var identity=string.Format(System.Globalization.CultureInfo.InvariantCulture,"{0:x8}:{1:x8}{2:x8}",
                lease.Volume,(uint)(lease.Id>>32),(uint)lease.Id);
            var command=new StringBuilder(QuoteArgument(image.Path));
            foreach(var arg in args)command.Append(' ').Append(QuoteArgument(arg));
            command.Append(' ').Append(QuoteArgument("--managed-lease")).Append(' ').Append(QuoteArgument(identity))
                .Append(' ').Append(QuoteArgument(leaseValue.ToString(System.Globalization.CultureInfo.InvariantCulture)))
                .Append(' ').Append(QuoteArgument("--managed-core"))
                .Append(' ').Append(QuoteArgument(coreValue.ToString(System.Globalization.CultureInfo.InvariantCulture)))
                .Append(' ').Append(QuoteArgument("--managed-ready"))
                .Append(' ').Append(QuoteArgument(readyValue.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            if(command.Length>=32766)throw new IOException("Managed launch command too long");
            IntPtr attributes=IntPtr.Zero,handleList=IntPtr.Zero,jobList=IntPtr.Zero;
            bool initialized=false;
            ProcessInfo child=default;
            try {
                UIntPtr size=UIntPtr.Zero;
                InitializeProcThreadAttributeList(IntPtr.Zero,2,0,ref size);
                if(size.ToUInt64()==0||size.ToUInt64()>65536)throw ChildFailure("Child attribute sizing");
                attributes=Marshal.AllocHGlobal((int)size.ToUInt64());
                if(!InitializeProcThreadAttributeList(attributes,2,0,ref size))
                    throw ChildFailure("Child attribute initialization");
                initialized=true;
                handleList=Marshal.AllocHGlobal(4*IntPtr.Size);
                Marshal.WriteIntPtr(handleList,0,childLease.DangerousGetHandle());
                Marshal.WriteIntPtr(handleList,IntPtr.Size,childCore.DangerousGetHandle());
                Marshal.WriteIntPtr(handleList,2*IntPtr.Size,childReady.DangerousGetHandle());
                Marshal.WriteIntPtr(handleList,3*IntPtr.Size,childNul.DangerousGetHandle());
                jobList=Marshal.AllocHGlobal(IntPtr.Size);
                Marshal.WriteIntPtr(jobList,job.DangerousGetHandle());
                if(!UpdateProcThreadAttribute(attributes,0,new UIntPtr(AttributeHandleList),handleList,
                    new UIntPtr((uint)(4*IntPtr.Size)),IntPtr.Zero,IntPtr.Zero)||
                    !UpdateProcThreadAttribute(attributes,0,new UIntPtr(AttributeJobList),jobList,
                    new UIntPtr((uint)IntPtr.Size),IntPtr.Zero,IntPtr.Zero))
                    throw ChildFailure("Child restricted attributes");
                var startup=new StartupInfoEx();
                startup.Startup.cb=(uint)Marshal.SizeOf<StartupInfoEx>();
                startup.Startup.flags=StartUseStdHandles;
                startup.Startup.input=startup.Startup.output=startup.Startup.error=childNul.DangerousGetHandle();
                startup.Attributes=attributes;
                if(!CreateProcessW(image.Path,command,IntPtr.Zero,IntPtr.Zero,true,
                    CreateSuspended|CreateNoWindow|ExtendedStartupInfoPresent,
                    IntPtr.Zero,directory.Path,ref startup,out child))
                    throw ChildFailure("Managed launch creation");
            } finally {
                if(initialized)DeleteProcThreadAttributeList(attributes);
                if(attributes!=IntPtr.Zero)Marshal.FreeHGlobal(attributes);
                if(handleList!=IntPtr.Zero)Marshal.FreeHGlobal(handleList);
                if(jobList!=IntPtr.Zero)Marshal.FreeHGlobal(jobList);
            }
            using var process=new SafeFileHandle(child.Process,true);
            using var thread=new SafeFileHandle(child.Thread,true);
            // Close only the parent's inheritable duplicates. The child already
            // holds its lock, core, and ready handles. The original lock stays open.
            childLease.Dispose();childCore.Dispose();childReady.Dispose();childNul.Dispose();
            bool live=false,inJob=false;
            try {
                if(!IsProcessInJob(process,job,out bool member)||!member)
                    throw new IOException("Managed launch Job membership unconfirmed");
                inJob=true;
                var mapped=new StringBuilder(32768);uint length=(uint)mapped.Capacity;
                if(!QueryFullProcessImageNameW(process,0,mapped,ref length)||
                    !String.Equals(mapped.ToString(),image.Path,StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Managed launch image differs from pin");
                CheckAll();
                if(ResumeThread(thread)!=1)throw ChildFailure("Managed launch resume");
                uint wait=WaitForMultipleObjects(2,new IntPtr[]{process.DangerousGetHandle(),ready.DangerousGetHandle()},false,(uint)timeoutMs);
                if(wait==0xFFFFFFFFu)throw ChildFailure("Managed launch wait");
                if(wait==WaitTimeout)throw new IOException("Managed launch timed out before ready");
                if(wait!=1)throw new IOException("Managed launch exited before ready");
                uint state=WaitForSingleObject(process,0);
                if(state!=WaitTimeout)throw new IOException("Managed launch exited before ready");
                CheckAll();
                RequireOwnedPin(lease);AssertIdentityPin(core);
                var cleared=new JobLimits();
                if(!SetInformationJobObject(job,9,ref cleared,(uint)Marshal.SizeOf<JobLimits>()))
                    throw ChildFailure("Managed launch detach");
                if(!QueryJobLimits(job,9,out var applied,(uint)Marshal.SizeOf<JobLimits>(),IntPtr.Zero)||
                    (applied.Basic.Flags&KillOnJobClose)!=0)
                    throw new IOException("Managed launch detach refused");
                state=WaitForSingleObject(process,0);
                if(state!=WaitTimeout)throw new IOException("Managed launch exited before ready");
                live=true;
                return child.ProcessId;
            } finally {
                if(!live) {
                    if(!inJob) {
                        uint state=WaitForSingleObject(process,0);
                        if(state!=WaitObject&&state!=WaitTimeout)throw ChildFailure("Child wait");
                        if(state==WaitTimeout&&!TerminateProcess(process,ChildTimeoutExit)) {
                            int error=Marshal.GetLastWin32Error();
                            if(WaitForSingleObject(process,0)!=WaitObject)
                                throw new NativeFailure("Child process termination",error);
                        }
                    }
                    StopChild(process,job);
                }
            }
        }

        static void NtCheck(int status,string operation) {
            // All handles are synchronous; warnings/partial results are
            // refused instead of treating a partial enumeration as complete.
            if(status!=0) throw new NativeFailure(operation+" (NTSTATUS 0x"+unchecked((uint)status).ToString("X8")+")",(int)RtlNtStatusToDosError(status));
        }
        internal static FileInformation Info(SafeFileHandle handle,bool dir) {
            if(handle.IsInvalid || handle.IsClosed || GetFileType(handle)!=1)
                throw new IOException("Installer handle is not an open disk object");
            if(!GetFileInformationByHandle(handle,out var info))
                throw new NativeFailure("Handle identity",Marshal.GetLastWin32Error());
            if(((info.Attributes&0x10)!=0)!=dir || (info.Attributes&0x400)!=0 ||
                (!dir && info.Links!=1))
                throw new IOException("Installer reparse, kind or hard-link identity refused");
            if(dir) {
                // Case-sensitive NTFS namespaces are deliberately outside
                // this engine's case-insensitive archive contract.
                if(!GetFileInformationByHandleEx(handle,23,out uint flags,4))
                    throw new NativeFailure("Directory case policy",Marshal.GetLastWin32Error());
                if(flags!=0) throw new IOException("Case-sensitive installer directory refused");
            }
            return info;
        }
        static string Full(string path) {
            if(String.IsNullOrEmpty(path) || !System.IO.Path.IsPathFullyQualified(path))
                throw new IOException("Absolute local installer path required");
            string full=System.IO.Path.GetFullPath(path);
            if(full.Length<3 || !((full[0]>='A'&&full[0]<='Z')||(full[0]>='a'&&full[0]<='z')) || full[1]!=':' || full[2]!='\\' ||
                full.StartsWith(@"\\",StringComparison.Ordinal) || full.IndexOf(':',2)>=0)
                throw new IOException("Only local drive paths are supported");
            full=System.IO.Path.TrimEndingDirectorySeparator(full);
            foreach(var name in full.Substring(3).Split('\\',StringSplitOptions.RemoveEmptyEntries))
                Component(name);
            return full;
        }
        static void Component(string name) {
            if(String.IsNullOrEmpty(name)||name.Length>255||name=="."||name==".."||
                name.EndsWith(".")||name.EndsWith(" ")||name.IndexOfAny(new[]{'\\','/',':','\0','~','<','>','"','|','?','*'})>=0||
                name.Any(c=>c<32))
                throw new IOException("Unsafe installer path component");
            string baseName=name.Split('.')[0].ToUpperInvariant();
            if(baseName=="CON"||baseName=="PRN"||baseName=="AUX"||baseName=="NUL"||
                baseName=="CONIN$"||baseName=="CONOUT$"||
                (baseName.Length==4&&(baseName.StartsWith("COM")||baseName.StartsWith("LPT"))&&
                    "123456789¹²³".Contains(baseName[3])))
                throw new IOException("Reserved installer path component");
        }
        void Capacity() {
            if(disposed || pins.Count>=MaxPins) throw new IOException("Installer handle budget exhausted");
        }
        Pin Remember(string path,SafeFileHandle handle,bool dir,bool delete,bool created,bool write,bool exclusiveRead=false,bool attributeOnly=false) {
            var pin=new Pin(path,handle,dir,delete,created,write,exclusiveRead,attributeOnly);
            try {
                Capacity(); pins.Add(path,pin); return pin;
            } catch { pin.Dispose(); throw; }
        }
        Pin Root(string path) {
            string root=path.Substring(0,3);
            if(pins.TryGetValue(root,out var prior)) { prior.Check(); return prior; }
            Capacity();
            // No network, removable, substituted or unsupported volume.
            if(GetDriveTypeW(root)!=3) throw new IOException("Fixed local installer volume required");
            var h=CreateFileW(@"\\?\"+root,ReadData|Traverse|ReadAttributes|Synchronize,
                ShareRead|ShareWrite,IntPtr.Zero,3,0x02000000|OpenReparse,IntPtr.Zero);
            if(h.IsInvalid){int code=Marshal.GetLastWin32Error();h.Dispose();throw new NativeFailure("Volume root open",code);}
            try {
                var physical=new StringBuilder(32768);
                uint size=GetFinalPathNameByHandleW(h,physical,(uint)physical.Capacity,0);
                if(size==0||size>=physical.Capacity||
                    !String.Equals(physical.ToString(),@"\\?\"+root,StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Substituted or unqualified volume root refused");
                var fs=new StringBuilder(32);
                if(!GetVolumeInformationByHandleW(h,null,0,out _,out _,out _,fs,(uint)fs.Capacity))
                    throw new NativeFailure("Volume identity",Marshal.GetLastWin32Error());
                if(!String.Equals(fs.ToString(),"NTFS",StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Only local NTFS installer volumes are supported");
                return Remember(root,h,true,false,false,false);
            } catch { h.Dispose(); throw; }
        }
        Pin Relative(Pin parent,string name,bool dir,bool create,bool delete,bool write,bool exclusive,bool identity=false) {
            parent.Check(); Component(name); Capacity();
            string path=System.IO.Path.Combine(parent.Path,name);
            if(pins.ContainsKey(path)) throw new IOException("Installer attempted duplicate creation or incompatible open");
            uint access,share;
            if(identity){
                if(dir||create||delete||write||exclusive)
                    throw new IOException("Incompatible identity open");
                // Attribute-only. Share read and write so SQLite can open the same file.
                // No delete access and no delete share.
                access=ReadAttributes|Synchronize;
                share=ShareRead|ShareWrite;
            }else{
                access=dir ? ReadData|Traverse|ReadAttributes|Synchronize : GenericRead|Synchronize|ReadAttributes;
                if(write) access|=GenericWrite;
                if(delete) access|=DeleteAccess;
                // Parent directory handles deny rename/delete. Namespace operations
                // use the physical parent handle, not its (possibly changed) name.
                // File data handles deny write/delete, or all sharing for mutation.
                share=dir?ShareRead|ShareWrite:(exclusive?0:ShareRead);
            }
            IntPtr chars=IntPtr.Zero, u=IntPtr.Zero;
            try {
                chars=Marshal.StringToHGlobalUni(name);
                var us=new UnicodeString{Length=(ushort)(name.Length*2),MaximumLength=(ushort)((name.Length+1)*2),Buffer=chars};
                u=Marshal.AllocHGlobal(Marshal.SizeOf<UnicodeString>());Marshal.StructureToPtr(us,u,false);
                var attrs=new ObjectAttributes{Length=Marshal.SizeOf<ObjectAttributes>(),
                    RootDirectory=parent.Handle.DangerousGetHandle(),ObjectName=u,
                    Attributes=ObjCaseInsensitive|ObjDontReparse};
                int status=NtCreateFile(out IntPtr raw,access,ref attrs,out var io,IntPtr.Zero,
                    dir?0u:0x80u,share,create?FileCreate:FileOpen,
                    (dir?DirectoryFile:NonDirectoryFile)|Synchronous|OpenReparse,IntPtr.Zero,0);
                GC.KeepAlive(parent);
                NtCheck(status,create?"Native create-new":"Native open");
                var h=new SafeFileHandle(raw,true);
                try {
                    if(io.Information.ToUInt64()!=(create?2UL:1UL)) throw new IOException("Unexpected create disposition");
                    var pin=Remember(path,h,dir,delete,create,write,!dir&&exclusive&&!create&&!write&&!delete,identity);
                    if(pin.Volume!=parent.Volume){pins.Remove(path);pin.Dispose();throw new IOException("Installer volume changed");}
                    return pin;
                } catch {h.Dispose();throw;}
            } finally {if(u!=IntPtr.Zero)Marshal.FreeHGlobal(u);if(chars!=IntPtr.Zero)Marshal.FreeHGlobal(chars);}
        }
        Pin ExistingDir(string path,bool delete) {
            path=Full(path);
            if(pins.TryGetValue(path,out var prior)){
                if(!prior.Directory || (delete&&!prior.CanDelete))throw new IOException("Incompatible directory capability");
                prior.Check();return prior;
            }
            if(path.Length==3) {if(delete)throw new IOException("Cannot remove volume root");return Root(path);}
            var parent=ExistingDir(System.IO.Path.GetDirectoryName(path),false);
            return Relative(parent,System.IO.Path.GetFileName(path),true,false,delete,false,false);
        }
        public Pin Directory(string path,bool delete=false){return ExistingDir(path,delete);}
        public Pin TryDirectory(string path,bool delete=false){
            try{return ExistingDir(path,delete);}catch(NativeFailure e)when(e.Win32==2||e.Win32==3){return null;}
        }
        public Pin CreateDirectory(string path,bool delete=false){
            path=Full(path);if(path.Length==3)throw new IOException("Cannot create a volume root");
            return Relative(ExistingDir(System.IO.Path.GetDirectoryName(path),false),System.IO.Path.GetFileName(path),
                true,true,delete,false,false);
        }
        public Pin EnsureDirectory(string path,bool delete=false){
            path=Full(path);
            var found=TryDirectory(path,delete);
            if(found!=null)return found;
            if(path.Length==3)throw new IOException("Missing volume");
            EnsureDirectory(System.IO.Path.GetDirectoryName(path));
            return CreateDirectory(path,delete);
        }
        public Pin File(string path,string mode="read"){
            path=Full(path);
            if(mode!="read"&&mode!="delete"&&mode!="new"&&mode!="lock"&&mode!="new_lock"&&mode!="exclusive_read"&&mode!="identity")
                throw new IOException("Unknown installer file mode");
            bool identity=mode=="identity";
            if(pins.TryGetValue(path,out var prior)){
                if(prior.Directory||mode=="new"||mode=="new_lock"||prior.AttributeOnly!=identity||
                    prior.ExclusiveRead!=(mode=="exclusive_read")||
                    (mode=="delete"&&!prior.CanDelete)||
                    (mode=="lock"&&!prior.Stream.CanWrite))throw new IOException("Incompatible file capability");
                if(identity){AssertIdentityPin(prior);return prior;}
                prior.Check();return prior;
            }
            if(identity){
                var opened=Relative(ExistingDir(System.IO.Path.GetDirectoryName(path),false),System.IO.Path.GetFileName(path),
                    false,false,false,false,false,true);
                try{AssertIdentityPin(opened);return opened;}
                catch{pins.Remove(opened.Path);opened.Dispose();throw;}
            }
            bool create=mode=="new"||mode=="new_lock",write=create||mode=="lock";
            return Relative(ExistingDir(System.IO.Path.GetDirectoryName(path),false),System.IO.Path.GetFileName(path),
                false,create,mode=="new"||mode=="delete",write,mode!="read");
        }
        public Pin TryFile(string path,string mode="read"){
            try{return File(path,mode);}catch(NativeFailure e)when(e.Win32==2||e.Win32==3){return null;}
        }
        public string[] Names(Pin directory) {
            if(!directory.Directory)throw new IOException("Directory capability required");
            directory.Check();var names=new List<string>();
            var unique=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            const int size=65536;
            IntPtr buffer=Marshal.AllocHGlobal(size);
            try {
                byte restart=1;
                while(true){
                    int status=NtQueryDirectoryFile(directory.Handle,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,
                        out var io,buffer,size,12,0,IntPtr.Zero,restart);
                    restart=0;
                    if(status==StatusNoMoreFiles)break;
                    NtCheck(status,"Directory enumeration");
                    ulong used=io.Information.ToUInt64();
                    if(used<12||used>size)throw new IOException("Invalid directory enumeration");
                    int offset=0;
                    while(true){
                        if((ulong)offset+12>used)throw new IOException("Invalid directory record");
                        int next=Marshal.ReadInt32(buffer,offset),length=Marshal.ReadInt32(buffer,offset+8);
                        if(length<2||(length&1)!=0||(ulong)offset+12+(ulong)length>used)
                            throw new IOException("Invalid directory name");
                        string name=Marshal.PtrToStringUni(IntPtr.Add(buffer,offset+12),length/2);
                        if(name!="."&&name!=".."){
                            Component(name);
                            if(!unique.Add(name)||names.Count>=MaxEntries)throw new IOException("Ambiguous or oversized installer inventory");
                            names.Add(name);
                        }
                        if(next==0)break;
                        if(next<12+length||(ulong)offset+(ulong)next>=used)throw new IOException("Invalid directory offset");
                        offset+=next;
                    }
                }
                directory.Check();
                return names.ToArray();
            } finally {Marshal.FreeHGlobal(buffer);}
        }
        public void CheckAll(){foreach(var p in pins.Values)p.Check();}
        public Pin Lock(string path) {
            var found=TryFile(path,"lock");
            var pin=found??File(path,"new_lock");
            if(!pin.Directory&&!pin.ExclusiveRead&&!pin.CanDelete&&pin.Stream!=null&&pin.Stream.CanWrite)
                pin.InstallerLock=true;
            return pin;
        }
        public string[] CreatedPaths() {return pins.Values.Where(p=>p.Created).Select(p=>p.Path).ToArray();}
        public void RenameNew(Pin file,string name) {
            if(file.Directory||!file.Created||!file.CanDelete||
                !pins.TryGetValue(file.Path,out var owner)||!Object.ReferenceEquals(owner,file))
                throw new IOException("Only an owned new file may be published");
            Component(name);file.Check();
            var parent=ExistingDir(System.IO.Path.GetDirectoryName(file.Path),false);
            string destination=System.IO.Path.Combine(parent.Path,name);
            if(pins.ContainsKey(destination))throw new IOException("Activation name already pinned");
            file.Stream.Flush(true);
            // FileRenameInformation: BOOLEAN ReplaceIfExists=false,
            // RootDirectory is the retained parent handle; the name is one component.
            // No POSIX replace semantics. A competing editor's file wins.
            byte[] chars=Encoding.Unicode.GetBytes(name);
            int rootOffset=IntPtr.Size, lengthOffset=2*IntPtr.Size, nameOffset=lengthOffset+4;
            int size=nameOffset+chars.Length;
            IntPtr buffer=Marshal.AllocHGlobal(size);
            try{
                for(int i=0;i<size;i++)Marshal.WriteByte(buffer,i,0);
                Marshal.WriteIntPtr(buffer,rootOffset,parent.Handle.DangerousGetHandle());
                Marshal.WriteInt32(buffer,lengthOffset,chars.Length);
                Marshal.Copy(chars,0,IntPtr.Add(buffer,nameOffset),chars.Length);
                NtCheck(NtSetInformationFile(file.Handle,out _,buffer,(uint)size,10),"No-replace activation publication");
                pins.Remove(file.Path);file.Path=destination;file.Created=false;pins.Add(destination,file);
            } finally {Marshal.FreeHGlobal(buffer);}
        }
        public IdentityWitness OpenIdentityWitness(Pin pin) {
            RequireOwnedPin(pin);
            // Attribute access is outside the share check, so this handle
            // coexists with the owned data pin and with a later share-none
            // delete pin. Sharing read, write and delete keeps those opens
            // legal. FILE_FLAG_OPEN_REPARSE_POINT does not follow a reparse;
            // Info refuses one. This handle outlives FileSystem.Dispose.
            pin.Check();
            // ReOpenFile can refuse directory handles. The original pin
            // denies renames, and the new handle must match its physical ID.
            var opened=CreateFileW(@"\\?\"+pin.Path,ReadAttributes,ShareRead|ShareWrite|ShareDelete,
                IntPtr.Zero,3,OpenReparse|(pin.Directory?0x02000000u:0u),IntPtr.Zero);
            int code=Marshal.GetLastWin32Error();
            GC.KeepAlive(pin);
            if(opened.IsInvalid){opened.Dispose();throw new NativeFailure("Identity witness",code);}
            try {
                var info=Info(opened,pin.Directory);
                ulong id=((ulong)info.IndexHigh<<32)|info.IndexLow;
                if(id==0||info.Volume!=pin.Volume||id!=pin.Id)
                    throw new IOException("Physical installer identity changed");
                return new IdentityWitness(opened,pin.Directory,info.Volume,id);
            } catch { opened.Dispose(); throw; }
        }
        public void Remove(Pin pin) {
            if(!pin.CanDelete||!pins.TryGetValue(pin.Path,out var owner)||!Object.ReferenceEquals(owner,pin))
                throw new IOException("No exact delete capability");
            pin.Check();
            if(pin.Directory && Names(pin).Length!=0)throw new IOException("Directory is not empty; foreign contents preserved");
            IntPtr buffer=Marshal.AllocHGlobal(1);
            try{
                Marshal.WriteByte(buffer,1);
                // Delete this exact opened link only. Never a recursive path
                // deletion or POSIX-style forced removal of an open editor.
                NtCheck(NtSetInformationFile(pin.Handle,out _,buffer,1,13),"Exact object deletion");
                pins.Remove(pin.Path);
                pin.Dispose();
            } finally {Marshal.FreeHGlobal(buffer);}
        }
        public void RemoveCreatedUnder(string directory) {
            string root=Full(directory),prefix=root+"\\";
            foreach(var pin in pins.Values.Where(p=>p.Created&&p.CanDelete&&
                (String.Equals(p.Path,root,StringComparison.OrdinalIgnoreCase)||p.Path.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)))
                .OrderByDescending(p=>p.Path.Length).ToArray()){
                Remove(pin);
            }
        }
        public void Dispose(){
            if(disposed)return;disposed=true;
            foreach(var p in pins.Values.OrderByDescending(p=>p.Path.Length))p.Dispose();
            pins.Clear();
        }
    }
}
