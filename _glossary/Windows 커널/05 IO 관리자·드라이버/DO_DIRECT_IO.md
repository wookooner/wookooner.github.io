---
title: "DO_DIRECT_IO"
ko: "직접 I/O 플래그"
kind: constant
aliases: ["DO_BUFFERED_IO"]
summary: "장치 객체의 Flags에 세우는 비트. READ/WRITE IRP의 버퍼를 MDL로 받을지(Direct), 커널 복사본으로 받을지(Buffered) 정한다."
defined_in: "WDK 헤더 (wdm.h) · DEVICE_OBJECT.Flags"
related: ["[[DEVICE_OBJECT]]", "[[MDL]]", "[[SystemBuffer]]", "[[Transfer type]]", "[[IoCreateDevice]]"]
status: draft
---

## 어떻게 쓰이나

- 드라이버가 `IoCreateDevice` 직후 `DeviceObject->Flags`에 세운다. `DO_DIRECT_IO`는 `0x10`, `DO_BUFFERED_IO`는 `0x4`다.
- 이 플래그는 `IRP_MJ_READ`/`IRP_MJ_WRITE`의 버퍼 전달 방식만 정한다.
  - `DO_BUFFERED_IO` → 버퍼가 `Irp->AssociatedIrp.SystemBuffer`로 복사돼 온다.
  - `DO_DIRECT_IO` → 사용자 페이지가 고정되고 `Irp->MdlAddress`에 MDL이 걸려 온다.
- 둘 다 세우지 않으면 READ/WRITE는 "Neither" 방식으로, 사용자 주소가 `Irp->UserBuffer`에 그대로 온다.

## 헷갈리는 점

- `IRP_MJ_DEVICE_CONTROL`(IOCTL)에는 적용되지 않는다. IOCTL의 전달 방식은 코드 하위 2비트([[Transfer type|METHOD_*]])가 따로 정한다.
- 플래그를 세우는 것과 실제 버퍼를 다루는 코드는 별개다. 플래그는 I/O Manager가 IRP를 어떻게 꾸밀지만 바꾼다.

## 확인 방법

- `dt nt!_DEVICE_OBJECT <주소> Flags`로 세워진 비트를 본다.
- PE에서는 `IoCreateDevice` 호출 뒤 `or dword ptr [obj+Flags], 10h` 형태로 나타난다.
