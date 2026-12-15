---
title: "IO_STACK_LOCATION"
ko: "I/O 스택 위치"
kind: struct
aliases: ["_IO_STACK_LOCATION", "PIO_STACK_LOCATION", "IoControlCode", "InputBufferLength", "OutputBufferLength", "IO_STACK_LOCATION.Flags", "IrpSp", "IoStackLocation"]
summary: "IRP에 딸린 드라이버별 정보 칸(배열). 요청 종류(MajorFunction)와 종류별 인자(IOCTL 코드·버퍼 길이 등), 그리고 아래 드라이버가 끝났을 때 부를 완료 루틴을 담는다."
defined_in: "WDK 헤더 (wdm.h) · 공개 구조체"
related: ["[[IRP]]", "[[IOCTL]]", "[[Type3InputBuffer]]", "[[Device stack]]", "[[IoGetCurrentIrpStackLocation]]", "[[IoGetNextIrpStackLocation]]", "[[IoSetCompletionRoutine]]", "[[IoSkipCurrentIrpStackLocation]]", "[[IoCopyCurrentIrpStackLocationToNext]]", "[[DEVICE_OBJECT.StackSize]]", "[[IO_STACK_LOCATION.MajorFunction]]"]
status: draft
---

## 한 줄 정의

IRP 하나에는 장치 스택 깊이(`DEVICE_OBJECT.StackSize`)만큼의 `IO_STACK_LOCATION` **배열**이 붙는다. 각 드라이버는 "자기 칸" 하나만 본다. 현재 칸은 `IoGetCurrentIrpStackLocation`, 아래 드라이버에게 줄 칸은 `IoGetNextIrpStackLocation`으로 꺼낸다.

## 주요 필드

- `MajorFunction` / `MinorFunction` — 요청 종류(IRP_MJ_*). 예: `IRP_MJ_DEVICE_CONTROL`, `IRP_MJ_READ`.
- `Flags`, `Control` — I/O 관리자용 플래그(예: `SL_PENDING_RETURNED`, 완료 루틴 호출 조건 `SL_INVOKE_ON_SUCCESS/ERROR/CANCEL`).
- `Parameters` — **union**. 요청 종류에 맞는 멤버만 의미가 있다.
  - `Parameters.DeviceIoControl.IoControlCode` / `.InputBufferLength` / `.OutputBufferLength` / `.Type3InputBuffer`([[Type3InputBuffer]]) — IOCTL.
  - `Parameters.Read.Length` / `.Write.Length` / `.ByteOffset` — 읽기·쓰기.
  - `Parameters.Create.SecurityContext` / `.Options` — CREATE.
- `DeviceObject` — 이 칸을 처리하는 장치([[DEVICE_OBJECT]]).
- `FileObject` — 요청이 들어온 파일 객체([[FILE_OBJECT]], 열린 핸들).
- `CompletionRoutine`([[IO_STACK_LOCATION.CompletionRoutine]]) / `Context` — **아래 드라이버가 완료한 뒤** 호출될 콜백과 그 인자. `IoSetCompletionRoutine`으로 "다음" 칸에 설정한다.

## 현재 칸 vs 다음 칸 (핵심)

- `IoGetCurrentIrpStackLocation(Irp)` — **내가 처리할** 칸.
- `IoGetNextIrpStackLocation(Irp)` — **아래 드라이버에게 넘길** 칸. `IoCallDriver`가 `CurrentLocation`을 하나 내려 이 칸을 현재 칸으로 만든다.
- 아래로 넘기는 세 가지 방식:
  - `IoCopyCurrentIrpStackLocationToNext` — 내 칸을 복사해 넘김(완료 루틴을 걸 때). → [[IoCopyCurrentIrpStackLocationToNext]]
  - `IoSkipCurrentIrpStackLocation` — 칸을 그대로 재사용(완료 루틴 없이 통과). → [[IoSkipCurrentIrpStackLocation]]
  - `IoSetCompletionRoutine` — 다음 칸에 완료 콜백 설치. → [[IoSetCompletionRoutine]]

## 보안에서 왜 중요한가

- `Parameters`의 길이·코드 값은 **사용자가 정한 값**이다. 실제 버퍼 크기와 맞는지 드라이버가 매번 검사해야 한다(미검사 → 풀 오버플로/정보 유출).
- METHOD_NEITHER에서는 `Type3InputBuffer`와 `IRP.UserBuffer`가 **유저 주소 그대로**다. 이 값을 두 번 읽으면 그 사이 다른 스레드가 바꿀 수 있다([[Double fetch]]). 한 번 읽어 커널 버퍼에 복사하고 그 복사본만 써야 한다.
- 완료 루틴은 보통 **임의 스레드 문맥 · ≤ DISPATCH_LEVEL**에서 돈다. 여기서 페이지 가능 메모리 접근·블로킹은 금지. `Context` 수명 관리 실수는 [[Use-after-free]]로 이어진다.
- 칸 개수는 `StackSize`로 고정된다([[DEVICE_OBJECT.StackSize]]). 스택 깊이를 넘겨 `IoGetNextIrpStackLocation`을 부르면 배열 밖을 건드린다.

## 확인 방법

- `!irp <주소>` — 그 IRP의 스택 위치를 전부(현재 칸 표시 포함) 보여준다.
- 배경: [_IO_STACK_LOCATION (wdm.h)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location)

## 공식 레퍼런스 (Microsoft Learn)

> The IO_STACK_LOCATION structure defines an I/O stack location, which is an entry in the I/O stack that is associated with each IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

### 필드

- [[IO_STACK_LOCATION.MajorFunction|MajorFunction]] — IRP 주 함수 코드
- [[IO_STACK_LOCATION.MinorFunction|MinorFunction]] — IRP 보조 함수 코드
- [[IO_STACK_LOCATION|Flags]]
- [[IO_STACK_LOCATION.Control|Control]] — 제어 플래그
- [[IO_STACK_LOCATION.Parameters|Parameters]] — 함수별 매개변수
- [[IO_STACK_LOCATION.Parameters.Create|Parameters.Create]] — Create 매개변수
- [[IO_STACK_LOCATION.Parameters.Create.SecurityContext|Parameters.Create.SecurityContext]] — 보안 컨텍스트
- [[IO_STACK_LOCATION.Parameters.Create.Options|Parameters.Create.Options]] — 옵션
- [[IO_STACK_LOCATION.Parameters.Create.FileAttributes|Parameters.Create.FileAttributes]] — 파일 특성
- [[IO_STACK_LOCATION.Parameters.Create.ShareAccess|Parameters.Create.ShareAccess]] — 공유 액세스
- [[IO_STACK_LOCATION.Parameters.Create.EaLength|Parameters.Create.EaLength]]
- [[IO_STACK_LOCATION.Parameters.CreatePipe|Parameters.CreatePipe]] — CreatePipe 매개변수
- [[IO_STACK_LOCATION.Parameters.CreatePipe.SecurityContext|Parameters.CreatePipe.SecurityContext]] — 보안 컨텍스트
- [[IO_STACK_LOCATION.Parameters.CreatePipe.Options|Parameters.CreatePipe.Options]] — 옵션
- [[IO_STACK_LOCATION.Parameters.CreatePipe.Reserved|Parameters.CreatePipe.Reserved]] — 예약됨
- [[IO_STACK_LOCATION.Parameters.CreatePipe.ShareAccess|Parameters.CreatePipe.ShareAccess]] — 공유 액세스
- [[IO_STACK_LOCATION.Parameters.CreatePipe.Parameters|Parameters.CreatePipe.Parameters]] — 매개변수
- [[IO_STACK_LOCATION.Parameters.CreateMailslot|Parameters.CreateMailslot]] — CreateMailslot 매개변수
- [[IO_STACK_LOCATION.Parameters.CreateMailslot.SecurityContext|Parameters.CreateMailslot.SecurityContext]] — 보안 컨텍스트
- [[IO_STACK_LOCATION.Parameters.CreateMailslot.Options|Parameters.CreateMailslot.Options]] — 옵션
- [[IO_STACK_LOCATION.Parameters.CreateMailslot.Reserved|Parameters.CreateMailslot.Reserved]] — 예약됨
- [[IO_STACK_LOCATION.Parameters.CreateMailslot.ShareAccess|Parameters.CreateMailslot.ShareAccess]] — 공유 액세스
- [[IO_STACK_LOCATION.Parameters.CreateMailslot.Parameters|Parameters.CreateMailslot.Parameters]] — 매개변수
- [[IO_STACK_LOCATION.Parameters.Read|Parameters.Read]] — Read 매개변수
- [[IO_STACK_LOCATION.Parameters.Read.Length|Parameters.Read.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.Read.Key|Parameters.Read.Key]] — 키
- [[IO_STACK_LOCATION.Parameters.Read.Flags|Parameters.Read.Flags]] — 플래그
- [[IO_STACK_LOCATION.Parameters.Read.ByteOffset|Parameters.Read.ByteOffset]] — 바이트 오프셋
- [[IO_STACK_LOCATION.Parameters.Write|Parameters.Write]] — Write 매개변수
- [[IO_STACK_LOCATION.Parameters.Write.Length|Parameters.Write.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.Write.Key|Parameters.Write.Key]] — 키
- [[IO_STACK_LOCATION.Parameters.Write.Flags|Parameters.Write.Flags]] — 플래그
- [[IO_STACK_LOCATION.Parameters.Write.ByteOffset|Parameters.Write.ByteOffset]] — 바이트 오프셋
- [[IO_STACK_LOCATION.Parameters.QueryDirectory|Parameters.QueryDirectory]] — QueryDirectory 매개변수
- [[IO_STACK_LOCATION.Parameters.QueryDirectory.Length|Parameters.QueryDirectory.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.QueryDirectory.FileName|Parameters.QueryDirectory.FileName]] — 파일 이름
- [[IO_STACK_LOCATION.Parameters.QueryDirectory.FileInformationClass|Parameters.QueryDirectory.FileInformationClass]]
- [[IO_STACK_LOCATION.Parameters.QueryDirectory.FileIndex|Parameters.QueryDirectory.FileIndex]] — 파일 인덱스
- [[IO_STACK_LOCATION.Parameters.NotifyDirectory|Parameters.NotifyDirectory]] — NotifyDirectory 매개변수
- [[IO_STACK_LOCATION.Parameters.NotifyDirectory.Length|Parameters.NotifyDirectory.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.NotifyDirectory.CompletionFilter|Parameters.NotifyDirectory.CompletionFilter]] — 완료 필터
- [[IO_STACK_LOCATION.Parameters.NotifyDirectoryEx|Parameters.NotifyDirectoryEx]] — NotifyDirectoryEx 매개변수
- [[IO_STACK_LOCATION.Parameters.NotifyDirectoryEx.Length|Parameters.NotifyDirectoryEx.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.NotifyDirectoryEx.CompletionFilter|Parameters.NotifyDirectoryEx.CompletionFilter]] — 완료 필터
- [[IO_STACK_LOCATION.Parameters.NotifyDirectoryEx.DirectoryNotifyInformationClass|Parameters.NotifyDirectoryEx.DirectoryNotifyInformationClass]]
- [[IO_STACK_LOCATION.Parameters.QueryFile|Parameters.QueryFile]] — QueryFile 매개변수
- [[IO_STACK_LOCATION.Parameters.QueryFile.Length|Parameters.QueryFile.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.QueryFile.FileInformationClass|Parameters.QueryFile.FileInformationClass]]
- [[IO_STACK_LOCATION.Parameters.SetFile|Parameters.SetFile]] — SetFile 매개변수
- [[IO_STACK_LOCATION.Parameters.SetFile.Length|Parameters.SetFile.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.SetFile.FileInformationClass|Parameters.SetFile.FileInformationClass]]
- [[IO_STACK_LOCATION.Parameters.SetFile.FileObject|Parameters.SetFile.FileObject]] — 파일 객체
- [[IO_STACK_LOCATION.Parameters.SetFile.ReplaceIfExists|Parameters.SetFile.ReplaceIfExists]]
- [[IO_STACK_LOCATION.Parameters.SetFile.AdvanceOnly|Parameters.SetFile.AdvanceOnly]]
- [[IO_STACK_LOCATION.Parameters.SetFile.ClusterCount|Parameters.SetFile.ClusterCount]] — 클러스터 수
- [[IO_STACK_LOCATION.Parameters.SetFile.DeleteHandle|Parameters.SetFile.DeleteHandle]] — 삭제 핸들
- [[IO_STACK_LOCATION.Parameters.QueryEa|Parameters.QueryEa]] — QueryEa 매개변수
- [[IO_STACK_LOCATION.Parameters.QueryEa.Length|Parameters.QueryEa.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.QueryEa.EaList|Parameters.QueryEa.EaList]]
- [[IO_STACK_LOCATION.Parameters.QueryEa.EaListLength|Parameters.QueryEa.EaListLength]]
- [[IO_STACK_LOCATION.Parameters.QueryEa.EaIndex|Parameters.QueryEa.EaIndex]]
- [[IO_STACK_LOCATION.Parameters.SetEa|Parameters.SetEa]] — SetEa 매개변수
- [[IO_STACK_LOCATION.Parameters.SetEa.Length|Parameters.SetEa.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.QueryVolume|Parameters.QueryVolume]] — QueryVolume 매개변수
- [[IO_STACK_LOCATION.Parameters.QueryVolume.Length|Parameters.QueryVolume.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.QueryVolume.FsInformationClass|Parameters.QueryVolume.FsInformationClass]]
- [[IO_STACK_LOCATION.Parameters.SetVolume|Parameters.SetVolume]] — SetVolume 매개변수
- [[IO_STACK_LOCATION.Parameters.SetVolume.Length|Parameters.SetVolume.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.SetVolume.FsInformationClass|Parameters.SetVolume.FsInformationClass]]
- [[IO_STACK_LOCATION.Parameters.FileSystemControl|Parameters.FileSystemControl]] — FileSystemControl 매개변수
- [[IO_STACK_LOCATION.Parameters.FileSystemControl.OutputBufferLength|Parameters.FileSystemControl.OutputBufferLength]] — 출력 버퍼 길이
- [[IO_STACK_LOCATION.Parameters.FileSystemControl.InputBufferLength|Parameters.FileSystemControl.InputBufferLength]] — 입력 버퍼 길이
- [[IO_STACK_LOCATION.Parameters.FileSystemControl.FsControlCode|Parameters.FileSystemControl.FsControlCode]]
- [[Type3InputBuffer|Parameters.FileSystemControl.Type3InputBuffer]]
- [[IO_STACK_LOCATION.Parameters.LockControl|Parameters.LockControl]] — LockControl 매개변수
- [[IO_STACK_LOCATION.Parameters.LockControl.Length|Parameters.LockControl.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.LockControl.Key|Parameters.LockControl.Key]] — 키
- [[IO_STACK_LOCATION.Parameters.LockControl.ByteOffset|Parameters.LockControl.ByteOffset]] — 바이트 오프셋
- [[IO_STACK_LOCATION.Parameters.DeviceIoControl|Parameters.DeviceIoControl]]
- [[IO_STACK_LOCATION.Parameters.DeviceIoControl.OutputBufferLength|Parameters.DeviceIoControl.OutputBufferLength]] — 출력 버퍼 길이
- [[IO_STACK_LOCATION.Parameters.DeviceIoControl.InputBufferLength|Parameters.DeviceIoControl.InputBufferLength]] — 입력 버퍼 길이
- [[IO_STACK_LOCATION.Parameters.DeviceIoControl.IoControlCode|Parameters.DeviceIoControl.IoControlCode]]
- [[Type3InputBuffer|Parameters.DeviceIoControl.Type3InputBuffer]]
- [[IO_STACK_LOCATION.Parameters.QuerySecurity|Parameters.QuerySecurity]] — QuerySecurity 매개변수
- [[IO_STACK_LOCATION.Parameters.QuerySecurity.SecurityInformation|Parameters.QuerySecurity.SecurityInformation]]
- [[IO_STACK_LOCATION.Parameters.QuerySecurity.Length|Parameters.QuerySecurity.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.SetSecurity|Parameters.SetSecurity]] — SetSecurity 매개변수
- [[IO_STACK_LOCATION.Parameters.SetSecurity.SecurityInformation|Parameters.SetSecurity.SecurityInformation]]
- [[IO_STACK_LOCATION.Parameters.SetSecurity.SecurityDescriptor|Parameters.SetSecurity.SecurityDescriptor]] — 보안 설명자
- [[IO_STACK_LOCATION.Parameters.MountVolume|Parameters.MountVolume]] — MountVolume 매개변수
- [[IO_STACK_LOCATION.Parameters.MountVolume.Vpb|Parameters.MountVolume.Vpb]]
- [[IO_STACK_LOCATION.Parameters.MountVolume.DeviceObject|Parameters.MountVolume.DeviceObject]] — 장치 객체
- [[IO_STACK_LOCATION.Parameters.MountVolume.OutputBufferLength|Parameters.MountVolume.OutputBufferLength]] — 출력 버퍼 길이
- [[IO_STACK_LOCATION.Parameters.VerifyVolume|Parameters.VerifyVolume]] — VerifyVolume 매개변수
- [[IO_STACK_LOCATION.Parameters.VerifyVolume.Vpb|Parameters.VerifyVolume.Vpb]]
- [[IO_STACK_LOCATION.Parameters.VerifyVolume.DeviceObject|Parameters.VerifyVolume.DeviceObject]] — 장치 객체
- [[IO_STACK_LOCATION.Parameters.Scsi|Parameters.Scsi]] — Scsi 매개변수
- [[IO_STACK_LOCATION.Parameters.Scsi.Srb|Parameters.Scsi.Srb]]
- [[IO_STACK_LOCATION.Parameters.QueryQuota|Parameters.QueryQuota]] — QueryQuota 매개변수
- [[IO_STACK_LOCATION.Parameters.QueryQuota.Length|Parameters.QueryQuota.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.QueryQuota.StartSid|Parameters.QueryQuota.StartSid]]
- [[IO_STACK_LOCATION.Parameters.QueryQuota.SidList|Parameters.QueryQuota.SidList]]
- [[IO_STACK_LOCATION.Parameters.QueryQuota.SidListLength|Parameters.QueryQuota.SidListLength]]
- [[IO_STACK_LOCATION.Parameters.SetQuota|Parameters.SetQuota]] — SetQuota 매개변수
- [[IO_STACK_LOCATION.Parameters.SetQuota.Length|Parameters.SetQuota.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.QueryDeviceRelations|Parameters.QueryDeviceRelations]] — QueryDeviceRelations 매개변수
- [[IO_STACK_LOCATION.Parameters.QueryDeviceRelations.Type|Parameters.QueryDeviceRelations.Type]] — 유형
- [[IO_STACK_LOCATION.Parameters.QueryInterface|Parameters.QueryInterface]] — QueryInterface 매개변수
- [[IO_STACK_LOCATION.Parameters.QueryInterface.InterfaceType|Parameters.QueryInterface.InterfaceType]]
- [[IO_STACK_LOCATION.Parameters.QueryInterface.Size|Parameters.QueryInterface.Size]] — 크기
- [[IO_STACK_LOCATION.Parameters.QueryInterface.Version|Parameters.QueryInterface.Version]] — 버전
- [[IO_STACK_LOCATION.Parameters.QueryInterface.Interface|Parameters.QueryInterface.Interface]] — 인터페이스
- [[IO_STACK_LOCATION.Parameters.QueryInterface.InterfaceSpecificData|Parameters.QueryInterface.InterfaceSpecificData]]
- [[IO_STACK_LOCATION.Parameters.DeviceCapabilities|Parameters.DeviceCapabilities]] — DeviceCapabilities 매개변수
- [[IO_STACK_LOCATION.Parameters.DeviceCapabilities.Capabilities|Parameters.DeviceCapabilities.Capabilities]] — 기능
- [[IO_STACK_LOCATION.Parameters.FilterResourceRequirements|Parameters.FilterResourceRequirements]] — FilterResourceRequirements 매개변수
- [[IO_STACK_LOCATION.Parameters.FilterResourceRequirements.IoResourceRequirementList|Parameters.FilterResourceRequirements.IoResourceRequirementList]]
- [[IO_STACK_LOCATION.Parameters.ReadWriteConfig|Parameters.ReadWriteConfig]] — ReadWriteConfig 매개변수
- [[IO_STACK_LOCATION.Parameters.ReadWriteConfig.WhichSpace|Parameters.ReadWriteConfig.WhichSpace]]
- [[IO_STACK_LOCATION.Parameters.ReadWriteConfig.Buffer|Parameters.ReadWriteConfig.Buffer]] — 버퍼
- [[IO_STACK_LOCATION.Parameters.ReadWriteConfig.Offset|Parameters.ReadWriteConfig.Offset]] — 오프셋
- [[IO_STACK_LOCATION.Parameters.ReadWriteConfig.Length|Parameters.ReadWriteConfig.Length]] — 길이
- [[IO_STACK_LOCATION.Parameters.SetLock|Parameters.SetLock]] — SetLock 매개변수
- [[IO_STACK_LOCATION.Parameters.SetLock.Lock|Parameters.SetLock.Lock]] — 락
- [[IO_STACK_LOCATION.Parameters.QueryId|Parameters.QueryId]] — QueryId 매개변수
- [[IO_STACK_LOCATION.Parameters.QueryId.IdType|Parameters.QueryId.IdType]]
- [[IO_STACK_LOCATION.Parameters.QueryDeviceText|Parameters.QueryDeviceText]] — QueryDeviceText 매개변수
- [[IO_STACK_LOCATION.Parameters.QueryDeviceText.DeviceTextType|Parameters.QueryDeviceText.DeviceTextType]]
- [[IO_STACK_LOCATION.Parameters.QueryDeviceText.LocaleId|Parameters.QueryDeviceText.LocaleId]]
- [[IO_STACK_LOCATION.Parameters.UsageNotification|Parameters.UsageNotification]] — UsageNotification 매개변수
- [[IO_STACK_LOCATION.Parameters.UsageNotification.InPath|Parameters.UsageNotification.InPath]]
- [[IO_STACK_LOCATION.Parameters.UsageNotification.Reserved[3]|Parameters.UsageNotification.Reserved[3]]] — 예약됨
- [[IO_STACK_LOCATION.Parameters.UsageNotification.Type|Parameters.UsageNotification.Type]] — 유형
- [[IO_STACK_LOCATION.Parameters.WaitWake|Parameters.WaitWake]] — WaitWake 매개변수
- [[IO_STACK_LOCATION.Parameters.WaitWake.PowerState|Parameters.WaitWake.PowerState]] — 전원 상태
- [[IO_STACK_LOCATION.Parameters.PowerSequence|Parameters.PowerSequence]] — PowerSequence 매개변수
- [[IO_STACK_LOCATION.Parameters.PowerSequence.PowerSequence|Parameters.PowerSequence.PowerSequence]]
- [[IO_STACK_LOCATION.Parameters.Power.SystemPowerStateContext|Parameters.Power.SystemPowerStateContext]]
- [[IO_STACK_LOCATION.Parameters.Power|Parameters.Power]] — Power 매개변수
- [[IO_STACK_LOCATION.Parameters.Power.SystemContext|Parameters.Power.SystemContext]]
- [[IO_STACK_LOCATION.Parameters.Power.Type|Parameters.Power.Type]] — 유형
- [[IO_STACK_LOCATION.Parameters.Power.State|Parameters.Power.State]] — 상태
- [[IO_STACK_LOCATION.Parameters.Power.ShutdownType|Parameters.Power.ShutdownType]] — 종료 유형
- [[IO_STACK_LOCATION.Parameters.StartDevice|Parameters.StartDevice]] — StartDevice 매개변수
- [[IO_STACK_LOCATION.Parameters.StartDevice.AllocatedResources|Parameters.StartDevice.AllocatedResources]]
- [[IO_STACK_LOCATION.Parameters.StartDevice.AllocatedResourcesTranslated|Parameters.StartDevice.AllocatedResourcesTranslated]]
- [[IO_STACK_LOCATION.Parameters.WMI|Parameters.WMI]] — WMI 매개변수
- [[IO_STACK_LOCATION.Parameters.WMI.ProviderId|Parameters.WMI.ProviderId]] — 공급자 ID
- [[IO_STACK_LOCATION.Parameters.WMI.DataPath|Parameters.WMI.DataPath]] — 데이터 경로
- [[IO_STACK_LOCATION.Parameters.WMI.BufferSize|Parameters.WMI.BufferSize]] — 버퍼 크기
- [[IO_STACK_LOCATION.Parameters.WMI.Buffer|Parameters.WMI.Buffer]] — 버퍼
- [[IO_STACK_LOCATION.Parameters.Others|Parameters.Others]] — 기타 매개변수
- [[IO_STACK_LOCATION.Parameters.Others.Argument1|Parameters.Others.Argument1]] — 인자 1
- [[IO_STACK_LOCATION.Parameters.Others.Argument2|Parameters.Others.Argument2]] — 인자 2
- [[IO_STACK_LOCATION.Parameters.Others.Argument3|Parameters.Others.Argument3]] — 인자 3
- [[IO_STACK_LOCATION.Parameters.Others.Argument4|Parameters.Others.Argument4]] — 인자 4
- [[IO_STACK_LOCATION.DeviceObject|DeviceObject]] — 대상 장치 객체
- [[IO_STACK_LOCATION.FileObject|FileObject]] — 파일 객체
- [[IO_STACK_LOCATION.CompletionRoutine|CompletionRoutine]]
- [[IO_STACK_LOCATION.Context|Context]] — 완료 컨텍스트

### 출처

- Microsoft Learn: [IO_STACK_LOCATION](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-_io_stack_location)
