<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="theme-color" content="#102744">
    <meta name="description" content="Discover course books, academic resources and campus reading at the KDU Global Book Store.">
    <title>KDU Global Book Store</title>
    <link rel="stylesheet" href="assets/css/site.css?v=20261121">
    <link rel="icon" type="image/png" href="assets/images/kdu.png">
    <script src="assets/js/site.js" defer></script>
</head>
<body>
    <header class="site-header">
        <div class="container nav-wrap">
            <a class="wordmark" href="index.php" aria-label="KDU Global Book Store home">
                <img class="brand-logo" src="assets/images/kdu-logo.png" alt="Kyungdong University">
            </a>
            <button class="menu-toggle" type="button" aria-expanded="false" aria-controls="primary-nav" aria-label="Open navigation">
                <span></span><span></span><span></span>
            </button>
            <nav class="primary-nav" id="primary-nav" aria-label="Main navigation">
                <a href="#about">About</a>
                <a class="nav-login" href="login.php">Sign in <span aria-hidden="true">→</span></a>
            </nav>
        </div>
    </header>

    <main>
        <section class="hero">
            <div class="hero-shade"></div>
            <div class="container hero-content">
                <p class="eyebrow eyebrow-light">KDU GLOBAL BOOK STORE</p>
                <h1>Your next chapter<br>starts here.</h1>
                <p class="hero-intro">A welcoming place for KDU students to discover books and support their studies.</p>
                <div class="hero-actions">
                    <a class="button button-gold" href="login.php">Student sign in <span aria-hidden="true">→</span></a>
                </div>
            </div>
        </section>

        <section class="about section-pad" id="about">
            <div class="container discover-grid">
                <div class="section-heading">
                    <p class="eyebrow">MADE FOR KDU STUDENTS</p>
                    <h2>A little space<br>to learn and grow.</h2>
                    <p class="section-copy">Sign in to your account to access the KDU Global Book Store and find resources for your studies.</p>
                    <a class="text-link" href="login.php">Go to sign in <span aria-hidden="true">→</span></a>
                </div>
                <div class="book-feature" role="img" aria-label="Shelves of books in a university library"></div>
            </div>
        </section>
    </main>

    <footer class="site-footer">
        <div class="container footer-inner">
            <span class="footer-copy">&copy; <?php echo date('Y'); ?> KDU Global Book Store</span>
        </div>
    </footer>
</body>
</html>
