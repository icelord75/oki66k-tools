; Synthetic ROM for the OKI66911 Ghidra module smoke test (CI).
; Build: asm662 -m 66911 smoke.asm smoke.bin
; Checks the P13 VCAL return-DD ABI (oki66911_p13.slaspec), M66911 SFR
; names, PSWH flags and LRB/USP propagation (PropagateLRB.java). Not a real
; ECU program.
                org 0000h
                dw      start                   ; 00 RESET
                dw      stub, stub, stub, stub  ; 02 BRK, 04 WDT, 06 NMI, 08 INT0
                dw      crank                   ; 0A CRANK
                dw      lrb_isr, stub, stub, stub ; 0C, 0E-12
                dw      stub, stub, stub, stub  ; 14-1A
                dw      stub, stub              ; 1C-1E
                dw      serial                  ; 20 SERIAL
                dw      stub, stub, stub        ; 22-26
                dw      svc_byte, svc_word      ; VCAL 0, 1
                dw      svc_byte, svc_word      ; VCAL 2, 3
                dw      stub, svc_word          ; VCAL 4, 5
                dw      svc_word, stub          ; VCAL 6, 7

                org 0038h
start:          lb      a, #12h                 ; DD=0
                vcal    1                       ; P13 ABI: returns with DD=1
                db      0d5h, 0c0h              ; ST A, 0c0h (word store)
                vcal    0                       ; P13 ABI: returns with DD=0
                db      0d5h, 0c2h              ; STB A, 0c2h (byte store)
                l       a, m_cap                ; DD=1, M66911 SFR
                st      a, m_ign1
                cal     sub1
                sj      $

sub1:           lb      a, #0
                rt

svc_word:       clr     a                       ; DD=1
                rt
svc_byte:       lb      a, #0                   ; DD=0
                rt
crank:          rti
serial:         rti
stub:           rti

; PSWH aliases. Exercise carry inversion (RX) and direct Z writes (P0IO.3).
                org 0100h
                sc
                xorb    PSWH, #080h
                jlt     badflag
                sc
                mb      PSWH.6, C
                jne     badflag
                xorb    PSWH, #040h
                jne     goodflag
badflag:        rc
goodflag:       rt

                org 0120h
                lb      a, #0
                l       a, #100h
                rt

; LRB/USP propagation (PropagateLRB.java). off(n) = ((LRB >> 5) << 8) | n,
; n[USP] = USP + n. The interrupt sets LRB and USP and calls subroutines
; that only use them.
                org 0140h
lrb_isr:        mov     lrb, #41h               ; off() page 200h
                mov     usp, #180h
                cal     lrb_sub                 ; LRB 41h, USP 180h
                cal     lrb_keep                ; saves and restores LRB
                cal     lrb_sub                 ; LRB 41h again
                cal     lrb_mixed               ; LRB 41h
                mov     lrb, #21h               ; off() page 100h
                cal     lrb_mixed               ; LRB 21h: callers differ
                rti

lrb_sub:        lb      a, off(35h)             ; 0235h
                stb     a, 24h[usp]             ; 01A4h
                cal     lrb_leaf                ; calls keep LRB/USP (cspec)
                lb      a, off(36h)             ; 0236h
                stb     a, 25h[usp]             ; 01A5h
                rt

lrb_keep:       pushs   lrb
                mov     lrb, #76h               ; off() page 300h
                lb      a, off(10h)             ; 0310h
                pops    lrb
                rt

lrb_mixed:      lb      a, off(35h)             ; 0235h or 0135h
                rt

lrb_leaf:       rt

; DIV/DIVB: quotient, remainder, C = divisor 0 (P13 0x348E: DIV; JLT).
; The test sets the operands and steps each instruction alone.
                org 01A0h
                divb                            ; A / r0 -> A, rest r1
                div                             ; er0:A / er2 -> er0:A, rest er1

; ACC and PSW through their data addresses (SFR 04-07): the CPU accesses the
; registers themselves (P13 05F7 STB A,ACCH; MUL). Each step runs alone.
                org 01B0h
                inc     ACC                     ; A + 1
                lb      a, ACCH                 ; AL <- AH, DD=0
                stb     a, ACCH                 ; AH <- AL
                mb      C, ACCH.7               ; C <- A.15
                lb      a, PSW                  ; AL <- PSWL
                l       a, ACC                  ; DD=1, A unchanged, Z
                sll     ACC                     ; A << 1, C <- A.15
                lcb     a, 01F0h[ACC]           ; ROM[01F0h + A]
                rt
                org 01F0h
                db      11h, 22h, 33h, 44h
