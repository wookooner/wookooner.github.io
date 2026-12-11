---
title: "Type3InputBuffer"
ko: "METHOD_NEITHER 입력 버퍼"
kind: field
aliases: []
summary: "METHOD_NEITHER IOCTL의 입력 버퍼 주소. 사용자 모드 주소가 검사 없이 그대로 넘어온다."
defined_in: "IO_STACK_LOCATION.Parameters.DeviceIoControl의 필드"
related: ["[[Transfer type]]", "[[ProbeForRead]]", "[[SEH]]", "[[Double fetch]]", "[[Arbitrary read-write]]", "[[IRP.UserBuffer]]"]
status: draft
---

## 어떻게 쓰이나

- `stack->Parameters.DeviceIoControl.Type3InputBuffer` (입력), `Irp->UserBuffer` (출력).
- 올바른 처리: `__try { ProbeForRead(buf, len, align); 커널 버퍼로 복사; } __except(...)`. → [[ProbeForRead]], [[SEH]]
- 요청 프로세스 문맥에서만 유효하다(최상위 드라이버의 디스패치 루틴).

## 헷갈리는 점

- **사용자가 커널 주소를 넣을 수도 있다.** 검사 없이 읽거나 쓰면 [[Arbitrary read-write|Arbitrary read/write]].
- 검사 후 같은 사용자 메모리를 다시 읽으면 [[Double fetch]].
- 이름의 "Type3"은 METHOD_NEITHER의 값 3에서 왔다.
