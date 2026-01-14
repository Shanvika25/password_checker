## Password Strength Checker

Live URL: https://shanvika-password-checker.vercel.app/

A modern, educational password strength checker built with **vanilla HTML, CSS, and JavaScript**.  
It analyzes password strength in real time, highlights weaknesses, and helps generate strong, memorable passwords.

### Features

- **Real-time strength analysis**
  - Live strength meter with color-coded bar (red → orange → yellow → green)
  - Score from 0–100 with categories: Very Weak, Weak, Fair, Good, Strong
  - Estimated **time to crack** based on length and character set size

- **Detailed feedback**
  - What the password is doing well vs. what needs improvement
  - Pattern detection for:
    - Common passwords (e.g., `password`, `123456`, `qwerty`, etc.)
    - Sequential characters (`abc`, `123`, keyboard patterns)
    - Repeated characters (`aaa`, `111`)
    - Date-like formats (e.g., `01012026`, `01-01-2026`)
  - Educational tips for making passwords stronger and more memorable

- **Requirements checklist**
  - At least 8 characters (12+ recommended)
  - Contains uppercase letters
  - Contains lowercase letters
  - Contains numbers
  - Contains special characters
  - No obvious keyboard / sequential / date patterns
  - Not in a common password list
  - Progress indicator showing **how many requirements are met (% complete)**

- **Password generator**
  - “Generate Strong Password” button
  - 16–20 character passwords containing upper/lowercase letters, numbers, and symbols
  - Avoids ambiguous characters like `0/O`, `1/l/I`
  - **Copy-to-clipboard** button for generated passwords

- **User experience & accessibility**
  - Smooth animations for the strength bar and feedback items
  - Responsive layout (mobile-friendly, touch-friendly buttons)
  - Tooltips explaining each requirement and why it matters
  - Dark / light mode toggle (preference saved using `localStorage`)
  - Uses semantic HTML with ARIA labels where appropriate

### Tech Stack

- **HTML5** – structure and layout
- **CSS3** – modern styling, responsive layout, dark/light theme
- **Vanilla JavaScript** – password analysis, pattern detection, entropy estimate, UI updates

### Getting Started (Local)

1. **Clone the repository**

```bash
git clone https://github.com/Shanvika25/password_checker.git
cd password_checker
```

2. **Open the app**

You can simply open the `index.html` file in your browser:

```bash
# On Windows (PowerShell)
start index.html
```

Or run a small static server (optional, but closer to production behavior):

```bash
# With Python
python -m http.server 8000
# Then open http://localhost:8000/index.html
```

### Project Structure

- `index.html` – main page with the password input, meters, and sections
- `style.css` – all styles (layout, animations, themes, responsiveness)
- `script.js` – password scoring, pattern detection, UI interactions, generator
- `README.md` – project documentation (this file)

### How It Works (High Level)

1. **Scoring**
   - Base score from length (extra points for 12+ and 16+ characters)
   - Bonuses for using lowercase, uppercase, digits, and symbols
   - Extra bonuses for mixing 3–4 character types
   - Penalties for common passwords, patterns, repeated chars, and date-like strings

2. **Entropy & time-to-crack**
   - Estimates character set size based on which character classes are present
   - Uses a simple offline attack model (≈10 billion guesses/second)
   - Converts estimated guesses to a human-readable “time to crack” (seconds → minutes → years)

3. **Feedback & suggestions**
   - Builds checklist + feedback items with clear icons:
     - ✓ strong / met
     - ✕ missing / needs improvement
     - ! warning / pattern detected
   - Generates example transformations based on the current password
   - Gives actionable advice for turning weak passwords into strong passphrases

### Contributing

If you’d like to extend this project (e.g., more pattern checks, localization, or advanced entropy models), feel free to fork the repo and open a pull request.

### License

This project is currently unlicensed; feel free to use it for learning or personal use. For production use or redistribution, consider adding a formal license (MIT, Apache-2.0, etc.) first.

