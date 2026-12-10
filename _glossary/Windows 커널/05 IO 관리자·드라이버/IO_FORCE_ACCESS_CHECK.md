---
title: "IO_FORCE_ACCESS_CHECK"
ko: "접근 검사 강제 플래그 (IO)"
kind: constant
aliases: ["IFAC"]
summary: "IoCreateFile Options 플래그. 파일 보안 설명자로 접근 검사를 하라는 뜻이지만, RequestorMode는 바꾸지 않고 IRP 스택에 SL_FORCE_ACCESS_CHECK만 켠다."
defined_in: "WDK 헤더 (wdm.h) · IoCreateFile의 Options 인자"
related: ["[[SL_FORCE_ACCESS_CHECK]]", "[[IO_NO_PARAMETER_CHECKING]]", "[[IoCreateFile]]", "[[OBJECT_ATTRIBUTES]]", "[[Access mode mismatch]]"]
status: draft
---

## 어떻게 쓰이나

- 시스템 스레드(이미 KernelMode)나 INPC 때문에 KernelMode가 된 호출에서 "그래도 사용자처럼 검사하라"는 뜻으로 쓴다.
- `IopCreateFile`은 이 플래그를 직접 보지 않고 ParseContext에 실어 보낸다. `IopParseDevice`가 [[IRP]]를 만들 때 [[IO_STACK_LOCATION]]의 `Flags`에 [[SL_FORCE_ACCESS_CHECK]]를 켠다.
- 받는 드라이버가 그 플래그를 확인해야 효과가 있다(NTFS는 확인함). → [[File system driver]]

## 헷갈리는 점

- 이름과 달리 **`Irp->RequestorMode`는 KernelMode 그대로**다. 드라이버가 RequestorMode만 보면 검사가 빠진다. → [[Access mode mismatch]]
- Object Manager 단계(심볼릭 링크 파싱 등)에는 효과가 없다. 거기까지 사용자 기준으로 검사하려면 `OBJ_FORCE_ACCESS_CHECK`가 필요하다. MS 권고: 사용자 요청이면 둘을 같이 쓴다.
- IFAC조차 없으면 SFAC가 생기지 않아서 NTFS도 검사하지 않는다.
