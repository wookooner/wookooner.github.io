---
title: "드라이버"
ko: "Driver"
kind: concept
aliases: ["드라이버", "Kernel driver", "커널 드라이버", ".sys"]
summary: "커널 모드에 로드되는 모듈(.sys). 장치 제어, 파일 시스템, 필터, 보안 감시 등 커널 기능을 확장한다."
related: ["[[DriverEntry]]", "[[DRIVER_OBJECT]]", "[[IOCTL]]", "[[Services key]]", "[[DSE]]"]
autolink: false
status: draft
---

## 어떻게 쓰이나

- PE 형식의 `.sys` 파일. 시작 함수는 [[DriverEntry]], 커널에서는 [[DRIVER_OBJECT]]로 표현된다.
- 종류: 장치 드라이버(하드웨어), 소프트웨어 드라이버(하드웨어 없음, 예: 보안 제품·도구), 파일 시스템 드라이버, [[Minifilter|미니필터]].
- 로드 방식: 서비스로 등록([[Services key]], `sc create … type= kernel`) → 시작. PnP 장치는 장치가 연결될 때 로드.
- 사용자 모드와는 보통 [[IOCTL]]로 통신한다.

## 헷갈리는 점

- 64비트 Windows는 서명된 드라이버만 로드한다. → [[DSE]]
- 드라이버 버그 = 커널 버그. 서명된 취약 드라이버는 공격 도구로도 쓰인다. → [[BYOVD]]

## 확인 방법

- WinDbg: `lm`, `!drvobj <이름> 2`; 명령: `driverquery`, `fltmc`
