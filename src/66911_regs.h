/* special function registers for M66911 (Honda PGM-FI, e.g. P13)
 *
 * The instruction set is the 66207 one (66207.op); only the peripheral map
 * differs. There is no public M66911 datasheet: this map is reconstructed
 * from P13 firmware (P13.sym, P13_maps.md). Rules:
 *   0x00-0x1E  core            - same as 66207
 *   0x1F-0x43  ports, PWM      - 66207 names kept, but the function differs,
 *                               see the table below
 *   m_*        confirmed M66911 registers; the high byte of a word gets "H"
 *   ADCRnH     high bytes read by P13 as A/D channels - kept from 66207
 *   sfr_XX     66207 SFR address with no confirmed M66911 name
 *
 * Real roles of the registers that keep a wrong 66207 name. The names are not
 * changed: listings, patches and P13.sym use them. Proof level:
 *   [ROM]  follows from P13 code (addresses of P13.bin)
 *   [note] only from the notes of AwonSawsay, not measured by us
 *
 *   0F  no name  0xA4 at start (07A7), checked at 0EBC [ROM];
 *                main clock divider for timers and PWM [note]
 *   1F  sfr_1f   PWM function of port 21 pins: bit 4 = EGR (3580) [ROM],
 *                bit 0 = idle valve [note]
 *   20  P0       direction of port 21: 0x11 = outputs on bits 0 and 4 [ROM]
 *   21  P0IO     port data: pins are read here (0D40, 0D9D) [ROM]
 *   22  P1       function select of port 24, bits 4-7: 1 = pin driven by the
 *                injector timer, 0 = by the port latch, which is 0 and opens
 *                the injector (0388, 03C0, 0591) [ROM]
 *   23  P1IO     direction of port 24, 0xFF = all outputs [ROM]
 *   24  P2       port data: bits 0-2 A/D multiplexer, 4-7 injectors [ROM];
 *                bit 3 ignition source select [note]
 *   25  P2IO     output port data: bit 1 external watchdog pulse (49C3),
 *                bit 2 O2 heater [ROM]
 *   26  P2SF     function and direction of port 28, both 0x06; which one
 *   27  no name  is which is not proven [ROM]
 *   28  P3       port data: bit 2 = ignition pin, read back at 0A96 [ROM]
 *   29  P3IO     edge latches, cleared by reading with RB: bit 3 injector
 *                feedback, 4 ignition feedback, 5 pulses from another MCU,
 *                6 CYL, 7 TDC; with 54.4 = 1 bit 7 means CKP [ROM]
 *   2A  P3SF     control of the idle valve PWM [ROM: written with 2D/2E]
 *   2B  no name  0 at start (0C57); PWM interrupt related [note]
 *   2C  P4       control of the EGR PWM [ROM]; bits 5-7 tick interrupt
 *                (vector 1C) enable and divider [note]
 *   2D  P4IO     PWM prescalers: low nibble idle valve, high nibble EGR
 *                [ROM: only this order gives the periods 0x800 and 0xA000]
 *   2E  P4SF     idle valve PWM compare, word, 0x00A0-0x0800 (39E0) [ROM]
 *   30  TM0      idle valve PWM counter, word, period 0x800 (0D9B) [ROM]
 *   3E  TMR3     EGR PWM compare, word = 0xA000 - duty (3B22) [ROM]
 *   40  TCON0    EGR PWM counter, word, period 0xA000 (0D3E); passing the
 *                compare value sets IRQH.1 (0D71) [ROM]
 *   42  TCON2    0xF0 at start (085A) [ROM]; interrupt enables of the
 *                one-shot timers 44-52 [note]
 *   43  TCON3    0 at start (0857) [ROM], function unknown
 *   54  sfr_54   bit 4 = crank interrupt source: 0 CKP, 1 TDC (0E39, 022E)
 *                [ROM]; bits 7-6 free-running counter divider [note]
 *   78, 79       baud reload N: 0x20 packet mode, 0x04 simple mode [ROM];
 *                baud = 312500 / (N + 1) fits the known rates [note]
 *   7A, 7B       frame setup: 80/80 packet, 85/81 simple mode [ROM]
 *   7C, 7D       transmit / receive buffer [ROM]
 *   7E           status: bit 3 address/command mark in simple mode (0063)
 *                [ROM]; 2 parity error, 4 / 5 transmit / receive interrupt
 *                enable, 6 transmit done, 7 byte received [note]
 */
{
	i=0x00;
	makesfr("ASSP"); makesfr("SSPH");
	makesfr("ALRB"); makesfr("LRBH");
	makesfr("PSW"); makesfr("zp_PSWH");
	makesfr("ACC");   makesfr("ACCH");
	i=0x10; makesfr("SBYCON"); makesfr("WDT");
	makesfr("PRPHF"); makesfr("STPACP");
	i=0x18; makesfr("IRQ"); makesfr("IRQH");
	makesfr("IE"); makesfr("IEH"); makesfr("EXICON");
	i=0x20; makesfr("P0"); makesfr("P0IO"); makesfr("P1"); makesfr("P1IO");
	makesfr("P2"); makesfr("P2IO"); makesfr("P2SF");
	i=0x28; makesfr("P3"); makesfr("P3IO"); makesfr("P3SF");
	i=0x2c; makesfr("P4"); makesfr("P4IO"); makesfr("P4SF");
	makesfr("P5");
	makesfr("TM0"); makesfr("TM0H"); makesfr("TMR0"); makesfr("TMR0H");
	makesfr("TM1"); makesfr("TM1H"); makesfr("TMR1"); makesfr("TMR1H");
	makesfr("TM2"); makesfr("TM2H"); makesfr("TMR2"); makesfr("TMR2H");
	makesfr("TM3"); makesfr("TM3H"); makesfr("TMR3"); makesfr("TMR3H");
	makesfr("TCON0"); makesfr("TCON1"); makesfr("TCON2"); makesfr("TCON3");
	i=0x44; makesfr("m_cnt44"); makesfr("m_cnt44H");	/* loaded 0xFFFF at start */
	makesfr("m_tmr46"); makesfr("m_tmr46H");		/* timer, loaded 0xF63B */
	i=0x48; makesfr("sfr_48"); makesfr("sfr_49"); makesfr("sfr_4A");
	i=0x4c; makesfr("m_inj1"); makesfr("m_inj1H");		/* injector timers, count down to 0xFFFF */
	makesfr("m_inj2"); makesfr("m_inj2H");
	makesfr("m_inj3"); makesfr("m_inj3H");
	makesfr("m_inj4"); makesfr("m_inj4H");
	makesfr("sfr_54"); makesfr("sfr_55");
	makesfr("m_frt"); makesfr("m_frtH");			/* free-running 16-bit counter, time base */
	makesfr("m_cap"); makesfr("m_capH");			/* crank event capture */
	i=0x60; makesfr("sfr_60"); makesfr("ADCR0H");
	makesfr("m_ign1"); makesfr("m_ign1H");			/* ignition timers (dwell/spark) */
	makesfr("m_ign2"); makesfr("m_ign2H");
	makesfr("m_adc_ctl"); makesfr("ADCR3H");		/* A/D control: channel codes */
	makesfr("sfr_68"); makesfr("ADCR4H");
	makesfr("sfr_6A"); makesfr("ADCR5H");
	makesfr("sfr_6C"); makesfr("ADCR6H");
	makesfr("sfr_6E"); makesfr("ADCR7H");
	makesfr("m_adc_w0"); makesfr("m_adc_w0H");		/* 16-bit A/D results */
	makesfr("m_adc_w1"); makesfr("m_adc_w1H");
	makesfr("m_adc_map"); makesfr("m_adc_mapH");		/* MAP */
	makesfr("m_adc_tps"); makesfr("m_adc_tpsH");		/* TPS */
	makesfr("m_ser_cfg0"); makesfr("m_ser_cfg1");		/* serial port setup 0x78-0x7B */
	makesfr("m_ser_cfg2"); makesfr("m_ser_cfg3");
	makesfr("m_ser_tx"); makesfr("m_ser_rx");		/* serial tx / rx buffers */
	makesfr("m_ser_stat");					/* serial status and interrupt enables, see above */
/**/
   i=0x80;
   makesfr("pr0_X1");  makesfr("pr0_X1H");
   makesfr("pr0_X2");  makesfr("pr0_X2H");
   makesfr("pr0_DP");  makesfr("pr0_DPH");
   makesfr("pr0_USP"); makesfr("pr0_USPH");
   makesfr("pr1_X1");  makesfr("pr1_X1H");
   makesfr("pr1_X2");  makesfr("pr1_X2H");
   makesfr("pr1_DP");  makesfr("pr1_DPH");
   makesfr("pr1_USP"); makesfr("pr1_USPH");
   makesfr("pr2_X1");  makesfr("pr2_X1H");
   makesfr("pr2_X2");  makesfr("pr2_X2H");
   makesfr("pr2_DP");  makesfr("pr2_DPH");
   makesfr("pr2_USP"); makesfr("pr2_USPH");
   makesfr("pr3_X1");  makesfr("pr3_X1H");
   makesfr("pr3_X2");  makesfr("pr3_X2H");
   makesfr("pr3_DP");  makesfr("pr3_DPH");
   makesfr("pr3_USP"); makesfr("pr3_USPH");
   makesfr("pr4_X1");  makesfr("pr4_X1H");
   makesfr("pr4_X2");  makesfr("pr4_X2H");
   makesfr("pr4_DP");  makesfr("pr4_DPH");
   makesfr("pr4_USP"); makesfr("pr4_USPH");
   makesfr("pr5_X1");  makesfr("pr5_X1H");
   makesfr("pr5_X2");  makesfr("pr5_X2H");
   makesfr("pr5_DP");  makesfr("pr5_DPH");
   makesfr("pr5_USP"); makesfr("pr5_USPH");
   makesfr("pr6_X1");  makesfr("pr6_X1H");
   makesfr("pr6_X2");  makesfr("pr6_X2H");
   makesfr("pr6_DP");  makesfr("pr6_DPH");
   makesfr("pr6_USP"); makesfr("pr6_USPH");
   makesfr("pr7_X1");  makesfr("pr7_X1H");
   makesfr("pr7_X2");  makesfr("pr7_X2H");
   makesfr("pr7_DP");  makesfr("pr7_DPH");
   makesfr("pr7_USP"); makesfr("pr7_USPH");
 /**/
}
