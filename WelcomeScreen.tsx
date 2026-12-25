import React, { useEffect, useState } from 'react';

export interface WelcomeScreenProps {
  onEnterVault: () => void;
}

const WELCOME_TEXT = '> welcome to zero_key.\nkeep it locked, keep it yours.';
const TYPING_INTERVAL_MS = 44;
const CURSOR_BLINK_MS = 530;

export const WelcomeScreen: React.FC<WelcomeScreenProps> = ({ onEnterVault }) => {
  const [typedLength, setTypedLength] = useState<number>(0);
  const [cursorVisible, setCursorVisible] = useState<boolean>(true);

  useEffect(() => {
    const typingTimer = window.setInterval(() => {
      setTypedLength((prev) => {
        if (prev >= WELCOME_TEXT.length) {
          window.clearInterval(typingTimer);
          return prev;
        }
        return prev + 1;
      });
    }, TYPING_INTERVAL_MS);

    return () => window.clearInterval(typingTimer);
  }, []);

  useEffect(() => {
    const blinkTimer = window.setInterval(() => {
      setCursorVisible((prev) => !prev);
    }, CURSOR_BLINK_MS);

    return () => window.clearInterval(blinkTimer);
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Enter' || e.key === 'Escape') {
        onEnterVault();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onEnterVault]);

  return (
    <div style={styles.overlay} role="dialog" aria-modal="true" aria-labelledby="zk-welcome-msg">
      <div style={styles.card}>
        <div style={styles.topBar}>
          <div style={styles.dotsGroup}>
            <span style={{ ...styles.dot, background: '#ff3b5c' }} />
            <span style={{ ...styles.dot, background: '#ffb020' }} />
            <span style={{ ...styles.dot, background: '#00ff41', boxShadow: '0 0 8px #00ff41' }} />
            <span style={styles.topBarTitle}>ACCESS_GRANTED // SESSION_INIT</span>
          </div>
          <span style={styles.topBarEnc}>ENC: AES-256-GCM</span>
        </div>

        <div style={styles.body}>
          <div style={styles.prompt}>root@zero_key:~$ ./welcome.sh</div>

          <div id="zk-welcome-msg" style={styles.message}>
            {WELCOME_TEXT.slice(0, typedLength)}
            <span
              aria-hidden="true"
              style={{
                ...styles.cursor,
                opacity: cursorVisible ? 1 : 0,
              }}
            />
          </div>

          <div style={styles.footer}>
            <span style={styles.footerStatus}>&gt; session secured // ready.</span>
            <button type="button" onClick={onEnterVault} style={styles.ctaButton}>
              [ ENTER_VAULT ]
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

const styles: Record<string, React.CSSProperties> = {
  overlay: {
    position: 'fixed',
    inset: 0,
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    padding: '20px',
    background:
      'radial-gradient(circle at 22% 24%, rgba(0, 255, 65, 0.12), transparent 46%), ' +
      'radial-gradient(circle at 78% 76%, rgba(0, 229, 255, 0.08), transparent 48%), ' +
      'rgba(1, 5, 3, 0.86)',
    backdropFilter: 'blur(12px)',
    WebkitBackdropFilter: 'blur(12px)',
    zIndex: 180,
    fontFamily: "'JetBrains Mono', 'Fira Code', 'Cascadia Code', Consolas, monospace",
  },
  card: {
    width: 'min(580px, 92vw)',
    background: 'rgba(4, 14, 9, 0.72)',
    backdropFilter: 'blur(22px)',
    WebkitBackdropFilter: 'blur(22px)',
    border: '1px solid rgba(0, 255, 65, 0.48)',
    borderRadius: '12px',
    boxShadow:
      '0 24px 64px rgba(0, 0, 0, 0.78), ' +
      '0 0 42px rgba(0, 255, 65, 0.18), ' +
      'inset 0 1px 0 rgba(255, 255, 255, 0.07)',
    overflow: 'hidden',
  },
  topBar: {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: '12px',
    padding: '11px 16px',
    background: 'rgba(0, 255, 65, 0.06)',
    borderBottom: '1px solid rgba(0, 255, 65, 0.24)',
    fontSize: '0.72rem',
    letterSpacing: '0.08em',
    color: '#00ff41',
  },
  dotsGroup: {
    display: 'flex',
    alignItems: 'center',
    gap: '7px',
  },
  dot: {
    width: '9px',
    height: '9px',
    borderRadius: '50%',
  },
  topBarTitle: {
    marginLeft: '6px',
  },
  topBarEnc: {
    whiteSpace: 'nowrap',
  },
  body: {
    padding: '30px 28px 26px',
    textAlign: 'left',
  },
  prompt: {
    fontSize: '0.8rem',
    color: 'rgba(0, 255, 157, 0.72)',
    marginBottom: '16px',
  },
  message: {
    fontSize: '1.24rem',
    lineHeight: 1.7,
    color: '#00ff41',
    textShadow: '0 0 14px rgba(0, 255, 65, 0.5)',
    minHeight: '3.4em',
    whiteSpace: 'pre-line',
    wordBreak: 'break-word',
  },
  cursor: {
    display: 'inline-block',
    width: '10px',
    height: '22px',
    background: '#00ff41',
    verticalAlign: '-4px',
    marginLeft: '4px',
    boxShadow: '0 0 10px rgba(0, 255, 65, 0.85)',
  },
  footer: {
    display: 'flex',
    flexWrap: 'wrap',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: '12px',
    marginTop: '24px',
    paddingTop: '16px',
    borderTop: '1px dashed rgba(0, 255, 65, 0.22)',
  },
  footerStatus: {
    fontSize: '0.74rem',
    color: 'rgba(0, 255, 157, 0.72)',
    letterSpacing: '0.06em',
  },
  ctaButton: {
    background: '#00ff41',
    color: '#021106',
    border: '1px solid #00ff41',
    borderRadius: '6px',
    padding: '9px 14px',
    fontFamily: 'inherit',
    fontSize: '0.8rem',
    fontWeight: 700,
    letterSpacing: '0.06em',
    cursor: 'pointer',
    boxShadow: '0 0 18px rgba(0, 255, 65, 0.35)',
  },
};

export default WelcomeScreen;
