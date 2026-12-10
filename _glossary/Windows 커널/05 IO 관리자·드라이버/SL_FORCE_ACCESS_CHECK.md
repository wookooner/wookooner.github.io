---
title: "SL_FORCE_ACCESS_CHECK"
ko: "접근 검사 강제 표시 (IRP 스택)"
kind: constant
aliases: ["SFAC"]
summary: "IRP_MJ_CREATE의 IO_STACK_LOCATION.Flags에 켜지는 플래그. 'RequestorMode가 KernelMode여도 사용자 요청처럼 접근 검사하라'는 표시."
defined_in: "WDK 헤더 (wdm.h) · IO_STACK_LOCATION.Flags (IRP_MJ_CREATE)"
related: ["[[IO_STACK_LOCATION]]", "[[IRP_MJ codes]]", "[[IO_FORCE_ACCESS_CHECK]]", "[[PreviousMode]]", "[[File system driver]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- `IoCreateFile*`에 [[IO_FORCE_ACCESS_CHECK]]를 주면 IO Manager가 켠다.
- 받는 드라이버의 `IRP_MJ_CREATE` 핸들러가 직접 확인해야 한다.

  ```c
  PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
  KPROCESSOR_MODE mode = (sp->Flags & SL_FORCE_ACCESS_CHECK) ? UserMode
                                                             : Irp->RequestorMode;
  ```

- NTFS는 이런 "실효 모드" 함수(`NtfsEffectiveMode`)로 모든 보안 판단을 한다. → [[File system driver]]

## 헷갈리는 점

- `IRP_MJ_CREATE`에서의 의미다. `Flags`의 비트 뜻은 주요 함수마다 다르다.
- 장치를 노출하는 드라이버는 파일 시스템을 구현하지 않아도 `IRP_MJ_CREATE`를 받으므로 같은 규칙을 따라야 한다. 안 따르면 Receiver 버그. → [[Access mode mismatch]]

## 확인 방법

- `dt nt!_IO_STACK_LOCATION <주소> MajorFunction Flags`
