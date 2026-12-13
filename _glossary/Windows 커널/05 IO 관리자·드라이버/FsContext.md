---
title: "FsContext"
ko: "파일 컨텍스트"
kind: field
aliases: ["FsContext2"]
summary: "FILE_OBJECT 안에 드라이버가 자유롭게 쓰도록 비워 둔 포인터. 보통 드라이버가 그 핸들에 대해 들고 있는 내부 상태를 가리킨다."
defined_in: "WDK 헤더 (wdm.h) · FILE_OBJECT 멤버"
related: ["[[FILE_OBJECT]]", "[[IRP]]", "[[CreateFile]]"]
status: draft
---

## 어떻게 쓰이나

- [[FILE_OBJECT]] 구조체의 멤버다. I/O Manager는 이 칸을 채우지 않고 비워 둔다.
- 드라이버가 `IRP_MJ_CREATE`를 처리할 때 자신의 소켓·파일·세션 상태를 할당하고 그 포인터를 여기에 저장한다. 이후 같은 핸들로 오는 요청마다 `irpSp->FileObject->FsContext`로 그 상태를 다시 꺼낸다.
- `FsContext2`는 두 번째 자유 포인터로, 파일 시스템에서는 흔히 열기 유형(디렉터리/파일) 구분에 쓴다.

## 헷갈리는 점

- 사용자 핸들 값이 아니다. 핸들은 I/O Manager가 이미 [[FILE_OBJECT]] 포인터로 바꿔서 드라이버에 넘긴다. `FsContext`는 그 파일 객체에서 다시 드라이버 내부 객체로 가는 포인터다.
- 구조와 수명은 전적으로 드라이버가 정한다. 공용 레이아웃이 없다.

## 확인 방법

- `dt nt!_FILE_OBJECT <주소>`에서 `FsContext` 오프셋(x64 0x18)을 확인한다.
