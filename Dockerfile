FROM node:24
ARG JUICE_SHOP_COMMIT=ab1f9935be5aaaaab0e9f9cfe5daf6f237764f23
ARG STATE=after
WORKDIR /juice-shop
RUN git init -q . \
 && git remote add origin https://github.com/juice-shop/juice-shop.git \
 && git fetch -q --depth 1 origin "$JUICE_SHOP_COMMIT" \
 && git checkout -q FETCH_HEAD
COPY test/api/rgr-regression.test.ts test/api/
COPY lib/ /tmp/rgr/lib/
COPY routes/ /tmp/rgr/routes/
COPY server.ts /tmp/rgr/
RUN if [ "$STATE" = "after" ]; then cp -r /tmp/rgr/. . ; fi
RUN npm ci && npm run build:server
EXPOSE 3000
CMD ["npm", "start"]
